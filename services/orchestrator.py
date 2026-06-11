import hashlib
import logging
from typing import List, Dict, Any, Tuple

from collectors.base_collector import RawObservation
from collectors.username_collector import UsernameCollector
from collectors.email_collector import EmailCollector
from collectors.domain_collector import DomainCollector
from collectors.phone_collector import PhoneCollector

from services.normalizer import ObservationNormalizer, NormalizedObservation
from services.entity_resolution import EntityResolver, ResolvedEntity

logger = logging.getLogger("looker.orchestrator")

class IngestionOrchestrator:
    def __init__(self):
        self.collectors = {
            "username": UsernameCollector(),
            "email": EmailCollector(),
            "domain": DomainCollector(),
            "phone": PhoneCollector()
        }

    def _normalize_selector(self, selector: str) -> str:
        s = selector.lower().strip()
        if "user name" in s or "username" in s or "handle" in s or "telegram" in s:
            return "username"
        if "email" in s:
            return "email"
        if "domain" in s:
            return "domain"
        if "phone" in s or "contact" in s:
            return "phone"
        return s

    def run(self, selector: str, value: str) -> Dict[str, Any]:
        """
        Runs the full ingestion pipeline:
        1. Selects and executes primary collector.
        2. Normalizes raw observations.
        3. Extracts secondary indicators (e.g., email mentioned in username check).
        4. Resolves entities and extracts implicit relationships.
        5. Computes helper representations for the ledger and ML scoring.
        """
        normalized_selector = self._normalize_selector(selector)
        raw_observations: List[RawObservation] = []

        # 1. Run primary collector
        collector = self.collectors.get(normalized_selector)
        if collector:
            try:
                logger.info(f"Running primary collector for {normalized_selector}: {value}")
                raw_observations.extend(collector.collect(value))
            except Exception as e:
                logger.error(f"Collector for {normalized_selector} failed: {e}")
        else:
            logger.warning(f"No collector found for selector '{selector}' (normalized: '{normalized_selector}')")

        # 2. Extract secondary indicators to perform single-depth correlation
        secondary_queries: List[Tuple[str, str]] = []
        email_pattern = r"\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}\b"
        
        # Scan raw evidence for potential secondary query targets
        for raw in raw_observations:
            text = f"{raw.evidence_text} {str(raw.raw_payload)}"
            
            # If primary was username, look for email to query next
            if normalized_selector == "username":
                emails = re.findall(email_pattern, text)
                for email in emails:
                    secondary_queries.append(("email", email.strip().lower()))

        # Run secondary collectors (up to a limit of 2 to keep query latency low)
        unique_secondaries = list(set(secondary_queries))[:2]
        for sec_type, sec_val in unique_secondaries:
            sec_collector = self.collectors.get(sec_type)
            if sec_collector:
                try:
                    logger.info(f"Running secondary correlation collector: {sec_type} -> {sec_val}")
                    raw_observations.extend(sec_collector.collect(sec_val))
                except Exception as e:
                    logger.error(f"Secondary collector for {sec_type} failed: {e}")

        # 3. Normalize all observations
        normalized_obs: List[NormalizedObservation] = []
        for raw in raw_observations:
            norm = ObservationNormalizer.normalize(raw)
            if norm:
                normalized_obs.append(norm)

        # 4. Resolve entities
        resolved_entities = EntityResolver.resolve(normalized_obs)

        # 5. Extract implicit relationships
        implicit_links = EntityResolver.extract_implicit_relationships(resolved_entities)

        # 6. Build legacy structure compatibility layers for app.py
        raw_indicators = {
            "username": [],
            "email": [],
            "domain": [],
            "phone": [],
            "ip": [],
            "upi": [],
            "crypto": []
        }
        
        for entity in resolved_entities:
            t = entity.entity_type
            if t in raw_indicators:
                raw_indicators[t].append(entity.value)

        # Deduplicate raw indicators lists
        for k in raw_indicators:
            raw_indicators[k] = sorted(list(set(raw_indicators[k])))

        # Find associated email
        associated_email = raw_indicators["email"][0] if raw_indicators["email"] else None

        # Build stable alias
        digest = hashlib.sha256(f"{normalized_selector}:{value.strip().lower()}".encode("utf-8")).hexdigest()[:10]
        scammer_alias = f"{normalized_selector}::{digest}"

        # Collect source hits (all observations raw payloads)
        source_hits = []
        for entity in resolved_entities:
            for obs in entity.observations:
                if obs.source != "phone_parser" and obs.source != "dns_resolver":
                    source_hits.append({
                        "title": f"Source: {obs.source}",
                        "snippet": obs.evidence_text,
                        "url": obs.raw_payload.get("url") or obs.raw_payload.get("uri_check") or ""
                    })

        return {
            "scammer_alias": scammer_alias,
            "observation_state": "observed" if resolved_entities else "unresolved",
            "source_reliability": 0.80 if resolved_entities else 0.0,
            "associated_email": associated_email,
            "shared_identifiers": raw_indicators["email"] + raw_indicators["username"],
            "shared_contacts": raw_indicators["phone"],
            "shared_infrastructure": raw_indicators["domain"] + raw_indicators["ip"],
            "raw_indicators": raw_indicators,
            "source_query": value,
            "collection_errors": [],
            "source_hits": source_hits,
            "collector_hits": source_hits if normalized_selector == "username" else [],
            "resolved_entities": resolved_entities,
            "implicit_links": implicit_links,
        }
import re # Make sure regex is imported
