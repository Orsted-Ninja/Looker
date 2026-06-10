import asyncio
import hashlib
import ipaddress
import re
from html.parser import HTMLParser
from typing import Dict, List, Optional

import requests
from celery import shared_task


INDICATOR_PATTERNS = {
    "phone": re.compile(r"(?<!\d)(?:\+?\d[\d\s().-]{7,}\d)(?!\d)"),
    "crypto": re.compile(r"\b(?:0x[a-fA-F0-9]{40}|[13][a-km-zA-HJ-NP-Z1-9]{25,34}|bc1[a-z0-9]{25,62})\b"),
    "ip": re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
    "telegram": re.compile(r"(?<!\w)@[\w_]{4,32}\b"),
    "upi": re.compile(r"\b[a-zA-Z0-9.\-_]{2,256}@[a-zA-Z]{2,64}\b"),
    "email": re.compile(r"\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}\b"),
    "domain": re.compile(r"\b(?:[a-zA-Z0-9-]{1,63}\.)+[a-zA-Z]{2,63}\b"),
}

SELECTOR_ALIASES = {
    "phone number": "phone",
    "crypto wallet": "crypto",
    "telegram handle": "telegram",
    "ip address": "ip",
    "upi id": "upi",
    "email": "email",
    "domain": "domain",
}

SOURCE_METADATA = [
    {"name": "DuckDuckGo HTML", "kind": "search", "reliability": 0.55, "observed": "public_search"},
    {"name": "ip-api.com", "kind": "geolocation", "reliability": 0.7, "observed": "ip_enrichment"},
]


class DuckDuckGoParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.results = []
        self._capture = None
        self._current = {}

    def handle_starttag(self, tag, attrs):
        attrs_dict = dict(attrs)
        class_name = attrs_dict.get("class", "")
        if tag == "a" and "result__a" in class_name:
            self._capture = "title"
            self._current = {"title": "", "url": attrs_dict.get("href", "")}
        elif tag in {"a", "div"} and "result__snippet" in class_name:
            self._capture = "snippet"
            self._current.setdefault("snippet", "")

    def handle_data(self, data):
        if self._capture:
            self._current[self._capture] = (self._current.get(self._capture, "") + " " + data).strip()

    def handle_endtag(self, tag):
        if self._capture == "title" and tag == "a":
            if self._current.get("title"):
                self.results.append(self._current)
            self._capture = None
        elif self._capture == "snippet" and tag in {"a", "div"}:
            self._capture = None


def _normalize_selector(selector: str) -> str:
    return SELECTOR_ALIASES.get(selector.lower().strip(), selector.lower().strip())


def _stable_alias(selector: str, value: str) -> str:
    digest = hashlib.sha256(f"{selector}:{value}".encode("utf-8")).hexdigest()[:10]
    return f"{selector.lower().replace(' ', '_')}::{digest}"


def _is_public_ip(value: str) -> bool:
    try:
        parsed = ipaddress.ip_address(value)
        return not (parsed.is_private or parsed.is_loopback or parsed.is_reserved or parsed.is_multicast)
    except ValueError:
        return False


def _clean_text(value: str) -> str:
    return re.sub(r"\s+", " ", value or "").strip()


def _dedupe(values: List[str]) -> List[str]:
    return sorted({_clean_text(item) for item in values if _clean_text(item)})


def _extract_indicators(text: str) -> Dict[str, List[str]]:
    matches = {}
    for key, pattern in INDICATOR_PATTERNS.items():
        matches[key] = _dedupe(pattern.findall(text or ""))
    matches["ip"] = [ip for ip in matches["ip"] if _is_public_ip(ip)]
    return matches


def _fetch_text(url: str, timeout: int = 12) -> str:
    response = requests.get(
        url,
        timeout=timeout,
        headers={
            "User-Agent": "Looker-OSINT/1.0 lawful-public-source-research",
            "Accept": "text/html,application/xhtml+xml",
        },
    )
    response.raise_for_status()
    return response.text


def _fetch_json(url: str, timeout: int = 12) -> dict:
    response = requests.get(url, timeout=timeout, headers={"User-Agent": "Looker-OSINT/1.0"})
    response.raise_for_status()
    return response.json()


def _parse_search_results(html: str) -> List[dict]:
    parser = DuckDuckGoParser()
    parser.feed(html or "")
    compact = []
    for result in parser.results[:8]:
        title = _clean_text(result.get("title", ""))
        snippet = _clean_text(result.get("snippet", ""))
        url = _clean_text(result.get("url", ""))
        if title or snippet:
            compact.append({"title": title, "snippet": snippet, "url": url})
    return compact


def _classify_observation(selector_key: str, value: str, extracted: Dict[str, List[str]], source_hits: List[dict]) -> str:
    if selector_key == "ip" and _is_public_ip(value):
        return "observed"
    if value in extracted.get(selector_key, []):
        return "observed"
    if source_hits:
        return "observed"
    if any(extracted.values()):
        return "inferred"
    return "unresolved"


def _source_reliability(selector_key: str, geo: Optional[dict], source_hits: List[dict], extracted: Dict[str, List[str]]) -> float:
    score = 0.0
    if source_hits:
        score += min(0.35, 0.08 * len(source_hits))
    if any(extracted.values()):
        score += 0.25
    if selector_key == "ip" and geo and geo.get("status") == "success":
        score += 0.3
    return min(0.9, round(score, 2))


def _build_graph(selector: str, value: str, alias: str, extracted: Dict[str, List[str]], geo: Optional[dict]) -> List[dict]:
    root_id = f"subject::{alias}"
    indicator_id = f"indicator::{selector}::{value}"
    elements = [
        {"data": {"id": root_id, "label": alias, "type": "subject"}},
        {"data": {"id": indicator_id, "label": value, "type": _normalize_selector(selector)}},
        {"data": {"source": root_id, "target": indicator_id, "label": "QUERIED_AS"}},
    ]

    for key, values in extracted.items():
        for item in values[:12]:
            node_id = f"{key}::{item}"
            elements.append({"data": {"id": node_id, "label": item, "type": key}})
            elements.append({"data": {"source": root_id, "target": node_id, "label": f"HAS_{key.upper()}"}})

    if geo and geo.get("status") == "success":
        geo_id = f"geo::{geo.get('query')}"
        label = ", ".join(part for part in [geo.get("city"), geo.get("regionName"), geo.get("country")] if part) or geo.get("query")
        elements.append({"data": {"id": geo_id, "label": label, "type": "geo"}})
        elements.append({"data": {"source": root_id, "target": geo_id, "label": "GEOLOCATED_TO"}})

    return elements


async def ingest_and_analyze(selector: str, value: str):
    selector_key = _normalize_selector(selector)
    normalized_value = _clean_text(value)
    quoted_value = requests.utils.quote(f'"{normalized_value}" scam fraud cyber complaint')
    query_url = f"https://html.duckduckgo.com/html/?q={quoted_value}"
    loop = asyncio.get_running_loop()

    tasks = [loop.run_in_executor(None, _fetch_text, query_url)]
    if selector_key == "ip" and _is_public_ip(normalized_value):
        geo_url = f"http://ip-api.com/json/{requests.utils.quote(normalized_value)}?fields=status,message,country,regionName,city,lat,lon,query"
        tasks.append(loop.run_in_executor(None, _fetch_json, geo_url))

    results = await asyncio.gather(*tasks, return_exceptions=True)
    html = ""
    geo: Optional[dict] = None
    collection_errors = []
    for result in results:
        if isinstance(result, Exception):
            collection_errors.append(str(result))
        elif isinstance(result, str):
            html = result
        elif isinstance(result, dict):
            geo = result

    source_hits = _parse_search_results(html)
    evidence_text = " ".join([html] + [f"{hit.get('title', '')} {hit.get('snippet', '')}" for hit in source_hits])
    extracted = _extract_indicators(evidence_text)

    associated_ip = normalized_value if selector_key == "ip" and _is_public_ip(normalized_value) else (extracted["ip"][0] if extracted["ip"] else None)
    latitude = float(geo.get("lat", 0.0)) if geo and geo.get("status") == "success" else None
    longitude = float(geo.get("lon", 0.0)) if geo and geo.get("status") == "success" else None
    observation_state = _classify_observation(selector_key, normalized_value, extracted, source_hits)
    source_reliability = _source_reliability(selector_key, geo, source_hits, extracted)
    alias = _stable_alias(selector, normalized_value)

    return {
        "selector_hint": selector,
        "normalized_selector": selector_key,
        "observation_state": observation_state,
        "source_reliability": source_reliability,
        "scammer_alias": alias,
        "associated_ip": associated_ip,
        "latitude": latitude,
        "longitude": longitude,
        "shared_identifiers": extracted["telegram"] + extracted["crypto"] + extracted["upi"] + extracted["email"] + extracted["domain"],
        "shared_contacts": extracted["phone"],
        "shared_infrastructure": extracted["ip"],
        "raw_indicators": extracted,
        "source_query": normalized_value,
        "collection_errors": collection_errors,
        "source_hits": source_hits,
        "public_sources": {
            "search": "DuckDuckGo HTML" if html else None,
            "ip_geo": "ip-api.com" if geo else None,
            "metadata": SOURCE_METADATA,
        },
        "graph_elements": _build_graph(selector, normalized_value, alias, extracted, geo),
    }


@shared_task(name="services.osint_worker.ingest_and_analyze")
def ingest_and_analyze_task(selector: str, value: str):
    return asyncio.run(ingest_and_analyze(selector, value))
