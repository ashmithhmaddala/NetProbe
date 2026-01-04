"""
Cleartext Authentication Detection (Stub)
==========================================

Detects cleartext authentication in HTTP traffic.

WHAT THIS RULE DETECTS:
-----------------------
1. HTTP Basic Authentication headers (credentials are base64 encoded, NOT encrypted)
2. Login form submissions over unencrypted HTTP
3. API keys in URL parameters or headers

WHY THIS MATTERS:
-----------------
Cleartext authentication is a serious security risk:
- Credentials can be sniffed by anyone on the network path
- Man-in-the-middle attacks can capture login credentials
- Legacy systems often still use unencrypted auth

REAL-WORLD THREATS:
-------------------
- Credential theft via network sniffing
- Session hijacking
- Privilege escalation using captured admin credentials
- Lateral movement using stolen credentials

MITRE ATT&CK MAPPING:
---------------------
- T1040: Network Sniffing
- T1557: Adversary-in-the-Middle

NOTE: This rule only detects the PRESENCE of auth headers,
it does NOT capture or log the actual credentials.
This is intentional for privacy protection.
"""

from typing import Optional, Dict, Any
from .base import BaseDetectionRule, DetectionFinding, Severity


class CleartextAuthRule(BaseDetectionRule):
    """
    Detection rule for cleartext authentication indicators.
    
    TODO: Implement full detection logic.
    Current status: Stub with interface definition.
    """
    
    @property
    def rule_name(self) -> str:
        return "Cleartext Authentication Detection"
    
    @property
    def rule_id(self) -> str:
        return "HTTP-001"
    
    @property
    def description(self) -> str:
        return "Detects authentication over unencrypted HTTP connections"
    
    @property
    def threat_context(self) -> str:
        return (
            "HTTP Basic Authentication and form-based login over unencrypted connections "
            "expose credentials to network sniffing attacks. Attackers on the same network "
            "or in a man-in-the-middle position can capture these credentials. This is "
            "especially dangerous on shared networks (WiFi, corporate LANs)."
        )
    
    @property
    def mitre_attack_id(self) -> str:
        return "T1040"  # Network Sniffing
    
    @property
    def false_positive_notes(self) -> str:
        return (
            "False positives may occur with: Internal APIs on trusted networks, "
            "health check endpoints with no sensitive data, development/test environments."
        )
    
    def analyze(
        self,
        protocol_data: Dict[str, Any],
        protocol_name: str
    ) -> Optional[DetectionFinding]:
        """
        Analyze HTTP traffic for cleartext authentication.
        
        TODO: Implement detection logic.
        
        Detection criteria:
        1. Check for Authorization: Basic header
        2. Check for login-related paths (POST to /login, /auth, etc.)
        3. Check for API key patterns in headers or URLs
        """
        if protocol_name != "http":
            return None
            
        # Check for Authorization header presence
        has_auth = protocol_data.get("has_auth_header", False)
        auth_type = protocol_data.get("auth_type", "")
        
        if not has_auth:
            return None
            
        # Basic auth over HTTP is always suspicious
        if auth_type.lower() == "basic":
            return self._create_finding(
                severity=Severity.HIGH,
                metadata={
                    "auth_type": auth_type,
                    "method": protocol_data.get("method", "unknown"),
                    "host": protocol_data.get("host", "unknown"),
                    "path": protocol_data.get("path", "unknown"),
                    "note": "Credentials NOT logged for privacy",
                },
                source_ip=protocol_data.get("src_ip"),
                destination_ip=protocol_data.get("dst_ip"),
                custom_description="HTTP Basic Authentication detected over unencrypted connection",
            )
            
        return None
