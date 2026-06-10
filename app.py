import asyncio
import html
import json
import os
import platform
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timezone
from pathlib import Path
from typing import List

import joblib
import uvicorn
from fastapi import BackgroundTasks, FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, Response
from neo4j import GraphDatabase
from pydantic import BaseModel, Field
from sklearn.linear_model import SGDClassifier

from services.osint_worker import ingest_and_analyze


app = FastAPI(title="LE Cyber Threat Intel Platform", version="3.2.0")

allowed_origins = [o.strip() for o in os.getenv("CORS_ORIGINS", "*").split(",") if o.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins if allowed_origins != ["*"] else ["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

API_KEY = os.getenv("LOOKER_API_KEY", "").strip()
NEO4J_URI = os.getenv("NEO4J_URI", "bolt://localhost:7687")
NEO4J_USER = os.getenv("NEO4J_USER", "neo4j")
NEO4J_PASSWORD = os.getenv("NEO4J_PASSWORD", "password123")
MODEL_PATH = os.getenv("MODEL_PATH", "intel_self_trainer.pkl")
CASE_STORE_PATH = os.getenv("CASE_STORE_PATH", "case_ledger.json")


def _open_graph_driver():
    if not NEO4J_PASSWORD:
        return None
    try:
        return GraphDatabase.driver(NEO4J_URI, auth=(NEO4J_USER, NEO4J_PASSWORD))
    except Exception:
        return None


graph_db = _open_graph_driver()
GRAPH_STORE_LOCK = threading.Lock()
GRAPH_STORE = {
    "nodes": {},
    "edges": [],
}
CASE_LOCK = threading.Lock()
CASE_LEDGER = []
AUDIT_LOCK = threading.Lock()
AUDIT_LOG_PATH = os.getenv("AUDIT_LOG_PATH", "audit_log.jsonl")
RATE_LIMIT_WINDOW_SECONDS = int(os.getenv("RATE_LIMIT_WINDOW_SECONDS", "60"))
RATE_LIMIT_MAX_REQUESTS = int(os.getenv("RATE_LIMIT_MAX_REQUESTS", "30"))
RATE_LIMITS = defaultdict(deque)
RATE_LIMIT_LOCK = threading.Lock()


def _load_or_init_model():
    if os.path.exists(MODEL_PATH):
        try:
            model = joblib.load(MODEL_PATH)
            model.predict([[0.0, 0.0, 0.0]])
            if hasattr(model, "classes_") and len(model.classes_) >= 2:
                return model
        except Exception:
            pass
    model = SGDClassifier(loss="log_loss", random_state=42)
    model.partial_fit([[0, 0, 0]], [0], classes=[0, 1])
    joblib.dump(model, MODEL_PATH)
    return model


ml_model = _load_or_init_model()


def _load_case_ledger():
    if not os.path.exists(CASE_STORE_PATH):
        return []
    try:
        with open(CASE_STORE_PATH, "r", encoding="utf-8-sig") as fh:
            data = json.load(fh)
        return data if isinstance(data, list) else []
    except Exception:
        return []


def _persist_case_ledger():
    try:
        with open(CASE_STORE_PATH, "w", encoding="utf-8") as fh:
            json.dump(CASE_LEDGER, fh, ensure_ascii=False, indent=2)
    except Exception:
        pass


def _append_audit(event_type: str, payload: dict):
    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event_type": event_type,
        "payload": payload,
    }
    try:
        with AUDIT_LOCK, open(AUDIT_LOG_PATH, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
    except Exception:
        pass


CASE_LEDGER = _load_case_ledger()


def _next_case_id() -> str:
    highest = 0
    for case_item in CASE_LEDGER:
        raw_id = str(case_item.get("id", ""))
        if raw_id.startswith("case-"):
            try:
                highest = max(highest, int(raw_id.split("-", 1)[1]))
            except ValueError:
                continue
    return f"case-{highest + 1:05d}"


class TargetQuery(BaseModel):
    selector: str = Field(..., examples=["Phone Number", "Crypto Wallet", "Telegram Handle", "IP Address", "UPI ID"])
    value: str = Field(..., min_length=1)


class FeedbackLoop(BaseModel):
    feature_vector: List[float] = Field(..., min_length=3, max_length=3)
    label: int = Field(..., ge=0, le=1)
    source_val: str | None = None
    target_val: str | None = None


class MaltegoTransformRequest(BaseModel):
    entity_type: str = Field(..., min_length=1)
    value: str = Field(..., min_length=1)
    limit: int = Field(10, ge=1, le=25)


def _require_api_key(request: Request):
    if not API_KEY:
        return
    if request.headers.get("x-api-key", "").strip() != API_KEY:
        raise HTTPException(status_code=401, detail="Invalid API key")


def _enforce_rate_limit(request: Request):
    client = request.client.host if request.client else "unknown"
    now = time.monotonic()
    with RATE_LIMIT_LOCK:
        bucket = RATE_LIMITS[client]
        while bucket and now - bucket[0] > RATE_LIMIT_WINDOW_SECONDS:
            bucket.popleft()
        if len(bucket) >= RATE_LIMIT_MAX_REQUESTS:
            raise HTTPException(status_code=429, detail="Rate limit exceeded")
        bucket.append(now)


def _indicator_set(case_item: dict, names: list[str]) -> set:
    raw = case_item.get("raw_indicators") or {}
    values = set()
    for name in names:
        field = raw.get(name) or []
        if isinstance(field, list):
            values.update(str(item).lower() for item in field if item)
    return values


def _case_correlation_features(entities: dict):
    candidate_identifiers = set(str(item).lower() for item in entities.get("shared_identifiers", []) if item)
    candidate_contacts = set(str(item).lower() for item in entities.get("shared_contacts", []) if item)
    candidate_infra = set(str(item).lower() for item in entities.get("shared_infrastructure", []) if item)
    queried_value = str(entities.get("source_query") or "").lower()
    matched_cases = []

    with CASE_LOCK:
        cases_snapshot = list(CASE_LEDGER)

    for case_item in cases_snapshot:
        identifier_overlap = candidate_identifiers & _indicator_set(case_item, ["telegram", "crypto", "upi", "email", "domain"])
        contact_overlap = candidate_contacts & _indicator_set(case_item, ["phone"])
        infra_overlap = candidate_infra & _indicator_set(case_item, ["ip", "domain"])
        direct_match = queried_value and queried_value == str(case_item.get("indicator_value") or "").lower()
        if identifier_overlap or contact_overlap or infra_overlap or direct_match:
            matched_cases.append(
                {
                    "case_id": case_item.get("id"),
                    "indicator_type": case_item.get("indicator_type"),
                    "indicator_value": case_item.get("indicator_value"),
                    "overlap": {
                        "identifiers": sorted(identifier_overlap),
                        "contacts": sorted(contact_overlap),
                        "infrastructure": sorted(infra_overlap),
                        "queried_indicator": [queried_value] if direct_match else [],
                    },
                }
            )

    features = [
        min(1.0, len(candidate_identifiers) / 3) if candidate_identifiers else 0.0,
        min(1.0, len(candidate_contacts) / 2) if candidate_contacts else 0.0,
        min(1.0, len(candidate_infra) / 2) if candidate_infra else 0.0,
    ]
    if matched_cases:
        features = [
            max(features[0], 1.0 if any(item["overlap"]["identifiers"] or item["overlap"]["queried_indicator"] for item in matched_cases) else features[0]),
            max(features[1], 1.0 if any(item["overlap"]["contacts"] for item in matched_cases) else features[1]),
            max(features[2], 1.0 if any(item["overlap"]["infrastructure"] for item in matched_cases) else features[2]),
        ]
    return features, matched_cases[:10]


def calculate_correlation(entities):
    features, matched_cases = _case_correlation_features(entities)
    prediction = int(ml_model.predict([features])[0])
    confidence = float(ml_model.predict_proba([features])[0][1])
    if entities.get("observation_state") == "unresolved":
        confidence = min(confidence, 0.25)
        prediction = 0
    elif matched_cases:
        confidence = max(confidence, min(0.95, 0.55 + (0.08 * len(matched_cases))))
        prediction = 1
    return prediction, confidence, features, matched_cases


def save_to_knowledge_graph(selector, value, entities):
    if graph_db is None:
        _record_in_memory_graph(selector, value, entities)
        return

    query = """
    MERGE (i:Indicator {type: $type, value: $value})
    MERGE (s:Scammer {alias: $alias})
    MERGE (s)-[:USES_INDICATOR]->(i)
    RETURN s, i
    """

    try:
        with graph_db.session() as session:
            session.run(
                query,
                type=selector,
                value=value,
                alias=entities["scammer_alias"],
            )
            if entities.get("associated_email"):
                session.run(
                    """
                    MATCH (s:Scammer {alias: $alias})
                    MERGE (email:EmailAddress {email: $email})
                    MERGE (s)-[:USES_EMAIL]->(email)
                    """,
                    alias=entities["scammer_alias"],
                    email=entities["associated_email"],
                )
    except Exception:
        _record_in_memory_graph(selector, value, entities)


def _record_in_memory_graph(selector, value, entities):
    scammer_id = f"scammer::{entities['scammer_alias']}"
    indicator_id = f"indicator::{selector}::{value}"

    with GRAPH_STORE_LOCK:
        GRAPH_STORE["nodes"][scammer_id] = {"data": {"id": scammer_id, "label": entities["scammer_alias"], "type": "subject"}}
        GRAPH_STORE["nodes"][indicator_id] = {"data": {"id": indicator_id, "label": value, "type": "indicator"}}

        GRAPH_STORE["edges"].append({"data": {"source": scammer_id, "target": indicator_id, "label": "USES"}})
        if entities.get("associated_email"):
            email_id = f"email::{entities['associated_email']}"
            GRAPH_STORE["nodes"][email_id] = {"data": {"id": email_id, "label": entities["associated_email"], "type": "email"}}
            GRAPH_STORE["edges"].append({"data": {"source": scammer_id, "target": email_id, "label": "USES_EMAIL"}})


def _record_case(query, extracted_data, ai_analysis):
    case_entry = {
        "id": _next_case_id(),
        "created_at": datetime.now(timezone.utc).isoformat(),
        "indicator_type": query.selector,
        "indicator_value": query.value,
        "scammer_alias": extracted_data["scammer_alias"],
        "associated_email": extracted_data.get("associated_email"),
        "confidence_score": ai_analysis["confidence_score"],
        "is_linked": ai_analysis["is_linked_to_known_syndicates"],
        "observation_state": extracted_data.get("observation_state", "inferred"),
        "source_reliability": extracted_data.get("source_reliability", 0.0),
        "public_sources": extracted_data.get("public_sources", {}),
        "source_hits": extracted_data.get("source_hits", []),
        "raw_indicators": extracted_data.get("raw_indicators", {}),
    }
    with CASE_LOCK:
        CASE_LEDGER.insert(0, case_entry)
        del CASE_LEDGER[200:]
        _persist_case_ledger()
    _append_audit("case_created", case_entry)
    return case_entry


def _maltego_entity_type(selector: str) -> str:
    mapping = {
        "phone number": "maltego.PhoneNumber",
        "phone": "maltego.PhoneNumber",
        "crypto wallet": "maltego.CryptoCurrencyAddress",
        "crypto": "maltego.CryptoCurrencyAddress",
        "telegram handle": "maltego.SocialNetwork",
        "telegram": "maltego.SocialNetwork",
        "ip address": "maltego.IPv4Address",
        "ip": "maltego.IPv4Address",
        "email": "maltego.EmailAddress",
        "domain": "maltego.Domain",
        "upi id": "maltego.Phrase",
        "upi": "maltego.Phrase",
    }
    return mapping.get(selector.lower().strip(), "maltego.Phrase")


def _maltego_xml_escape(value: str) -> str:
    return html.escape(str(value), quote=True)


def _build_maltego_response(query: MaltegoTransformRequest, extracted_data: dict, ai_analysis: dict) -> str:
    entities = [
        {
            "type": _maltego_entity_type(query.entity_type),
            "value": query.value,
            "fields": {
                "source": "Looker Threat Intel Platform",
                "confidence": f"{ai_analysis.get('confidence_score', 0.0):.2f}",
                "linked": str(ai_analysis.get("is_linked_to_known_syndicates", False)).lower(),
            },
        }
    ]

    for item in extracted_data.get("graph_elements", [])[: query.limit]:
        data = item.get("data", {})
        if "id" in data and data.get("id", "").startswith("subject::"):
            continue
        if "id" in data:
            label = data.get("label") or data["id"]
            entities.append(
                {
                    "type": _maltego_entity_type(str(data.get("type", "phrase"))),
                    "value": label,
                    "fields": {
                        "source": "Looker Threat Intel Platform",
                        "source_type": str(data.get("type", "")),
                    },
                }
            )

    xml_entities = []
    for entity in entities:
        additional_fields = "".join(
            f'<Field Name="{_maltego_xml_escape(key)}">{_maltego_xml_escape(value)}</Field>'
            for key, value in entity["fields"].items()
        )
        xml_entities.append(
            f"""
            <Entity Type="{_maltego_xml_escape(entity["type"])}">
              <Value>{_maltego_xml_escape(entity["value"])}</Value>
              <AdditionalFields>{additional_fields}</AdditionalFields>
            </Entity>
            """
        )

    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        "<MaltegoMessage>"
        "<MaltegoTransformResponseMessage>"
        "<Entities>"
        + "".join(xml_entities)
        + "</Entities>"
        "</MaltegoTransformResponseMessage>"
        "</MaltegoMessage>"
    )


def _build_case_maltego_export(case_item: dict) -> str:
    root_value = str(case_item.get("indicator_value") or case_item.get("scammer_alias") or "unknown")
    root_type = _maltego_entity_type(str(case_item.get("indicator_type") or "phrase"))
    email_value = case_item.get("associated_email")
    entities = [
        {
            "type": root_type,
            "value": root_value,
            "fields": {
                "case_id": str(case_item.get("id", "")),
                "confidence": f"{float(case_item.get('confidence_score', 0.0)):.2f}",
                "linked": str(bool(case_item.get("is_linked"))).lower(),
            },
        }
    ]
    if email_value:
        entities.append(
            {
                "type": "maltego.EmailAddress",
                "value": email_value,
                "fields": {
                    "case_id": str(case_item.get("id", "")),
                    "source": "Looker Threat Intel Platform",
                },
            }
        )
    xml_entities = []
    for entity in entities:
        additional_fields = "".join(
            f'<Field Name="{_maltego_xml_escape(key)}">{_maltego_xml_escape(value)}</Field>'
            for key, value in entity["fields"].items()
        )
        xml_entities.append(
            f'<Entity Type="{_maltego_xml_escape(entity["type"])}"><Value>{_maltego_xml_escape(entity["value"])}</Value><AdditionalFields>{additional_fields}</AdditionalFields></Entity>'
        )
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        "<MaltegoMessage><MaltegoTransformResponseMessage><Entities>"
        + "".join(xml_entities)
        + "</Entities></MaltegoTransformResponseMessage></MaltegoMessage>"
    )


@app.middleware("http")
async def auth_middleware(request: Request, call_next):
    if request.url.path.startswith("/api/"):
        try:
            _require_api_key(request)
            _enforce_rate_limit(request)
        except HTTPException as exc:
            return JSONResponse({"detail": exc.detail}, status_code=exc.status_code)
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    return response


@app.post("/api/investigate")
async def investigate_entity(query: TargetQuery, background_tasks: BackgroundTasks, request: Request):
    _require_api_key(request)
    extracted_data = await ingest_and_analyze(query.selector, query.value)
    is_linked, confidence, features, matched_cases = calculate_correlation(extracted_data)
    background_tasks.add_task(save_to_knowledge_graph, query.selector, query.value, extracted_data)
    with GRAPH_STORE_LOCK:
        for element in extracted_data.get("graph_elements", []):
            data = element.get("data", {})
            if "id" in data:
                GRAPH_STORE["nodes"][data["id"]] = element
            elif "source" in data and "target" in data:
                GRAPH_STORE["edges"].append(element)
    case_entry = _record_case(
        query,
        extracted_data,
        {
            "is_linked_to_known_syndicates": bool(is_linked),
            "confidence_score": confidence,
        },
    )
    _append_audit(
        "investigation_completed",
        {
            "case_id": case_entry["id"],
            "selector": query.selector,
            "value": query.value,
            "confidence_score": confidence,
            "observation_state": extracted_data.get("observation_state", "inferred"),
            "source_reliability": extracted_data.get("source_reliability", 0.0),
        },
    )
    return {
        "status": "Success",
        "input": query.value,
        "extracted_intelligence": extracted_data,
        "ai_analysis": {
            "is_linked_to_known_syndicates": bool(is_linked),
            "confidence_score": confidence,
            "feature_vector": features,
            "selector_hint": query.selector,
            "matched_cases": matched_cases,
            "model_note": "Incremental model is updated by analyst feedback; the knowledge graph updates on every investigation.",
        },
        "case": case_entry,
    }


@app.post("/api/train")
async def train_system_feedback(feedback: FeedbackLoop, request: Request):
    _require_api_key(request)
    global ml_model
    try:
        ml_model.partial_fit([feedback.feature_vector], [feedback.label])
        joblib.dump(ml_model, MODEL_PATH)
        return {"status": "Model successfully adapted and retrained", "current_features": feedback.feature_vector}
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc))


@app.get("/api/graph")
async def get_graph_data(request: Request):
    _require_api_key(request)
    with GRAPH_STORE_LOCK:
        return list(GRAPH_STORE["nodes"].values()) + list(GRAPH_STORE["edges"])


@app.get("/api/cases")
async def get_cases(request: Request):
    _require_api_key(request)
    with CASE_LOCK:
        return CASE_LEDGER[:100]


@app.get("/api/audit")
async def get_audit_log(request: Request):
    _require_api_key(request)
    if not os.path.exists(AUDIT_LOG_PATH):
        return []
    try:
        with open(AUDIT_LOG_PATH, "r", encoding="utf-8-sig") as fh:
            return [json.loads(line) for line in fh if line.strip()]
    except Exception:
        return []


@app.get("/api/maltego/export/{case_id}")
async def export_case_to_maltego(case_id: str, request: Request):
    _require_api_key(request)
    with CASE_LOCK:
        case_item = next((item for item in CASE_LEDGER if item.get("id") == case_id), None)
    if not case_item:
        raise HTTPException(status_code=404, detail="Case not found")
    _append_audit("maltego_export", {"case_id": case_id})
    return Response(content=_build_case_maltego_export(case_item), media_type="application/xml")


@app.post("/api/v1/looker/investigate")
async def investigate_entity_v1(payload: TargetQuery, background_tasks: BackgroundTasks, request: Request):
    return await investigate_entity(payload, background_tasks, request)


@app.post("/api/v1/looker/learn")
async def train_system_feedback_v1(payload: FeedbackLoop, request: Request):
    return await train_system_feedback(payload, request)


@app.get("/api/v1/looker/network")
async def get_graph_data_v1(request: Request):
    return await get_graph_data(request)


@app.post("/api/maltego/transform")
async def maltego_transform(payload: MaltegoTransformRequest, request: Request):
    _require_api_key(request)
    extracted_data = await ingest_and_analyze(payload.entity_type, payload.value)
    is_linked, confidence, features, matched_cases = calculate_correlation(extracted_data)
    response_xml = _build_maltego_response(
        payload,
        extracted_data,
        {
            "is_linked_to_known_syndicates": bool(is_linked),
            "confidence_score": confidence,
            "feature_vector": features,
            "matched_cases": matched_cases,
        },
    )
    _append_audit(
        "maltego_transform",
        {
            "entity_type": payload.entity_type,
            "value": payload.value,
            "confidence_score": confidence,
            "matched_cases": [item.get("case_id") for item in matched_cases],
        },
    )
    return Response(content=response_xml, media_type="application/xml")


@app.get("/", response_class=HTMLResponse)
async def serve_single_interface():
    html_path = Path(__file__).with_name("index.html.html")
    if html_path.exists():
        return HTMLResponse(html_path.read_text(encoding="utf-8"))
    return HTMLResponse("<html><body><h1>Interface not found</h1></body></html>")


if __name__ == "__main__":
    if platform.system() == "Windows":
        asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())
    uvicorn.run("app:app", host="0.0.0.0", port=8000, reload=True)
