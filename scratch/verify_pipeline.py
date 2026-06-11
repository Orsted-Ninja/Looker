import os
import sys
from pathlib import Path

# Add project root to sys.path
sys.path.append(str(Path(__file__).parent.parent))

from collectors.base_collector import RawObservation
from collectors.username_collector import UsernameCollector
from collectors.email_collector import EmailCollector
from collectors.domain_collector import DomainCollector
from collectors.phone_collector import PhoneCollector

from services.normalizer import ObservationNormalizer
from services.entity_resolution import EntityResolver
from services.correlation_engine import CorrelationEngine
from services.orchestrator import IngestionOrchestrator

def test_collectors():
    print("--- Testing Collectors ---")
    
    # 1. Test Username Collector (offline fallback check)
    uc = UsernameCollector()
    res = uc.collect("test_user")
    print(f"UsernameCollector returned {len(res)} observations.")
    for r in res[:2]:
        print(f"  Obs: {r.source} -> {r.value} ({r.evidence_text})")
        
    # 2. Test Email Collector
    ec = EmailCollector()
    res = ec.collect("john.doe@gmail.com")
    print(f"EmailCollector returned {len(res)} observations.")
    for r in res[:2]:
        print(f"  Obs: {r.source} -> {r.value} ({r.evidence_text})")
        
    # 3. Test Domain Collector
    dc = DomainCollector()
    res = dc.collect("google.com")
    print(f"DomainCollector returned {len(res)} observations.")
    for r in res[:2]:
        print(f"  Obs: {r.source} -> {r.value} ({r.evidence_text})")

    # 4. Test Phone Collector
    pc = PhoneCollector()
    res = pc.collect("+919999999999")
    print(f"PhoneCollector returned {len(res)} observations.")
    for r in res[:2]:
        print(f"  Obs: {r.source} -> {r.value} ({r.evidence_text})")

def test_normalization_and_resolution():
    print("\n--- Testing Normalization & Entity Resolution ---")
    
    raw_list = [
        RawObservation(entity_type="email", value="Abc@Test.Com", source="test"),
        RawObservation(entity_type="email address", value="abc@test.com", source="other"),
        RawObservation(entity_type="username", value="@ABC", source="test")
    ]
    
    normalized = []
    for raw in raw_list:
        norm = ObservationNormalizer.normalize(raw)
        if norm:
            normalized.append(norm)
            print(f"Normalized: {raw.entity_type} '{raw.value}' -> {norm.entity_type} '{norm.value}'")
            
    resolved = EntityResolver.resolve(normalized)
    print(f"Resolved into {len(resolved)} unique entities (deduplicated):")
    for r in resolved:
        print(f"  Entity: {r.entity_type} = {r.value} (Confidence: {r.confidence}, Sources: {r.sources})")

def test_orchestrator():
    print("\n--- Testing Orchestrator ---")
    orch = IngestionOrchestrator()
    res = orch.run("Username", "test_acc")
    print(f"Orchestrator finished. Scammer alias: {res['scammer_alias']}")
    print(f"Observation state: {res['observation_state']}")
    print(f"Associated email: {res['associated_email']}")
    print(f"Shared Identifiers: {res['shared_identifiers']}")
    print(f"Source hits count: {len(res['source_hits'])}")

if __name__ == "__main__":
    test_collectors()
    test_normalization_and_resolution()
    test_orchestrator()
    print("\nAll pipeline sanity tests PASSED successfully!")
