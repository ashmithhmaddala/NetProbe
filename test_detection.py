"""
Test script to demonstrate DNS tunneling detection without live capture.
This simulates packets to show how the detection works.
"""

import sys
sys.path.insert(0, '.')

from parsers.dns import DNSParser
from detections.dns_tunneling import DNSTunnelingRule, DNSHighFrequencyRule
from detections.base import DetectionEngine
from core.logger import ConsoleOnlyLogger

# Create components
dns_parser = DNSParser()
detection_engine = DetectionEngine()
detection_engine.register_rule(DNSTunnelingRule())
detection_engine.register_rule(DNSHighFrequencyRule())
logger = ConsoleOnlyLogger()

detection_engine.set_findings_callback(logger.log_detection)

print("=" * 60)
print("DNS Tunneling Detection Test")
print("=" * 60)

# Simulated DNS query metadata (as if parsed from real packets)
test_cases = [
    {
        "name": "Normal query",
        "data": {
            "timestamp": 1704369600,
            "is_response": False,
            "src_ip": "192.168.1.100",
            "dst_ip": "8.8.8.8",
            "queries": [{"name": "www.google.com", "type": "A"}],
            "query_length": 14,
            "subdomain_count": 2,
            "entropy": 2.8,
            "longest_label": 6,
        }
    },
    {
        "name": "Suspicious - High entropy subdomain (possible tunneling)",
        "data": {
            "timestamp": 1704369601,
            "is_response": False,
            "src_ip": "192.168.1.100",
            "dst_ip": "8.8.8.8",
            "queries": [{"name": "aGVsbG8gd29ybGQgdGhpcyBpcyBlbmNvZGVk.evil.com", "type": "TXT"}],
            "query_length": 52,
            "subdomain_count": 2,
            "entropy": 4.2,
            "longest_label": 40,
        }
    },
    {
        "name": "Very suspicious - Multiple indicators",
        "data": {
            "timestamp": 1704369602,
            "is_response": False,
            "src_ip": "192.168.1.100", 
            "dst_ip": "10.0.0.53",
            "queries": [{"name": "dGhpcyBpcyBhIHZlcnkgbG9uZyBlbmNvZGVkIHN0cmluZw.a.b.c.d.malware.net", "type": "NULL"}],
            "query_length": 68,
            "subdomain_count": 6,
            "entropy": 4.5,
            "longest_label": 45,
        }
    },
    {
        "name": "Normal - CDN with hash (may false positive)",
        "data": {
            "timestamp": 1704369603,
            "is_response": False,
            "src_ip": "192.168.1.100",
            "dst_ip": "8.8.8.8",
            "queries": [{"name": "abc123def456.cloudfront.net", "type": "A"}],
            "query_length": 27,
            "subdomain_count": 2,
            "entropy": 3.6,
            "longest_label": 12,
        }
    },
]

print("\nTesting DNS queries against tunneling detection rules...\n")

for i, test in enumerate(test_cases, 1):
    print(f"\n[Test {i}] {test['name']}")
    print(f"  Query: {test['data']['queries'][0]['name']}")
    print(f"  Type: {test['data']['queries'][0]['type']}")
    print(f"  Entropy: {test['data']['entropy']}, Length: {test['data']['query_length']}")
    
    # Run through detection engine
    findings = detection_engine.analyze({"dns": test["data"]})
    
    if not findings:
        print("  Result: ✓ No detection (appears benign)")
    # Findings are printed via the callback

print("\n" + "=" * 60)
print("Test complete!")
print("=" * 60)
