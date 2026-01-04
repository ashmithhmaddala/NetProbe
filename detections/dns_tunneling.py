"""
DNS Tunneling Detection Rule
============================

Detects potential DNS tunneling based on query characteristics.

WHAT IS DNS TUNNELING?
----------------------
DNS tunneling is a technique where data is encoded into DNS queries and
responses to bypass firewalls and exfiltrate data. Because DNS is almost
always allowed through firewalls, it's a popular covert channel.

Common DNS Tunneling Tools:
- iodine
- dnscat2
- dns2tcp
- Cobalt Strike DNS beacon

HOW THIS DETECTION WORKS:
-------------------------
DNS tunneling exhibits several characteristics:

1. HIGH ENTROPY: Encoded data (base64, hex) has higher randomness than
   normal domain names. Normal: "google.com" (low entropy).
   Tunneling: "aGVsbG8gd29ybGQ.evil.com" (high entropy).

2. LONG QUERIES: Tunneling packs data into subdomain labels.
   Normal queries: Usually < 30 characters total.
   Tunneling: Often 50-253 characters (DNS max length).

3. UNUSUAL RECORD TYPES: TXT and NULL records can carry more data
   and are commonly used in tunneling.

4. DEEP SUBDOMAINS: Tunneling often creates many subdomain levels.
   Normal: "www.example.com" (2 levels)
   Tunneling: "a.b.c.d.e.f.evil.com" (many levels)

MITRE ATT&CK MAPPING:
---------------------
- T1071.004: Application Layer Protocol: DNS
- T1048.003: Exfiltration Over Alternative Protocol: DNS

FALSE POSITIVES:
----------------
- CDN domains with encoded content hashes
- Anti-spam systems (DKIM, SPF lookups)
- Some legitimate cloud services
- Punycode internationalized domain names

TUNING RECOMMENDATIONS:
-----------------------
- Whitelist known CDN and cloud service domains
- Adjust entropy threshold based on your environment
- Monitor for repeated hits to same domain pattern
"""

from typing import Optional, Dict, Any
from .base import BaseDetectionRule, DetectionFinding, Severity


class DNSTunnelingRule(BaseDetectionRule):
    """
    Detection rule for potential DNS tunneling activity.
    
    This rule analyzes DNS query metadata to identify patterns
    consistent with data being tunneled over DNS.
    """
    
    # Configurable thresholds - adjust based on your environment
    DEFAULT_ENTROPY_THRESHOLD = 3.5      # Shannon entropy threshold
    DEFAULT_LENGTH_THRESHOLD = 50        # Query length threshold
    DEFAULT_LABEL_LENGTH_THRESHOLD = 30  # Longest label threshold
    DEFAULT_SUBDOMAIN_THRESHOLD = 4      # Subdomain count threshold
    
    # Query types commonly used in tunneling
    SUSPICIOUS_QUERY_TYPES = {"TXT", "NULL", "CNAME", "MX", "ANY"}
    
    def __init__(
        self,
        entropy_threshold: float = DEFAULT_ENTROPY_THRESHOLD,
        length_threshold: int = DEFAULT_LENGTH_THRESHOLD,
        label_length_threshold: int = DEFAULT_LABEL_LENGTH_THRESHOLD,
        subdomain_threshold: int = DEFAULT_SUBDOMAIN_THRESHOLD,
    ):
        """
        Initialize the DNS tunneling detection rule.
        
        Args:
            entropy_threshold: Minimum entropy to consider suspicious
            length_threshold: Minimum query length to consider suspicious
            label_length_threshold: Minimum label length to consider suspicious
            subdomain_threshold: Minimum subdomain count to consider suspicious
        """
        self.entropy_threshold = entropy_threshold
        self.length_threshold = length_threshold
        self.label_length_threshold = label_length_threshold
        self.subdomain_threshold = subdomain_threshold
        
    @property
    def rule_name(self) -> str:
        return "DNS Tunneling Detection"
    
    @property
    def rule_id(self) -> str:
        return "DNS-001"
    
    @property
    def description(self) -> str:
        return "Detects potential DNS tunneling based on query entropy, length, and structure"
    
    @property
    def threat_context(self) -> str:
        return (
            "DNS tunneling is used by attackers to exfiltrate data or establish "
            "command-and-control (C2) channels that bypass traditional security "
            "controls. Because DNS is rarely blocked, it provides a covert channel "
            "for malicious communications. Common tools include iodine, dnscat2, "
            "and Cobalt Strike DNS beacons."
        )
    
    @property
    def mitre_attack_id(self) -> str:
        return "T1071.004"  # Application Layer Protocol: DNS
    
    @property
    def false_positive_notes(self) -> str:
        return (
            "False positives may occur with: CDN domains with hash-based subdomains, "
            "DKIM/SPF email security lookups, cloud service provider domains, "
            "and internationalized domain names (IDN/Punycode)."
        )
    
    def analyze(
        self,
        protocol_data: Dict[str, Any],
        protocol_name: str
    ) -> Optional[DetectionFinding]:
        """
        Analyze DNS query for tunneling indicators.
        
        The detection uses a scoring system:
        - Each indicator adds to a suspicion score
        - Different indicators have different weights
        - Final severity depends on total score
        
        Args:
            protocol_data: Parsed DNS metadata
            protocol_name: Should be 'dns'
            
        Returns:
            DetectionFinding if tunneling indicators found, None otherwise
        """
        # Only process DNS data
        if protocol_name != "dns":
            return None
            
        # Only analyze queries (not responses)
        if protocol_data.get("is_response", True):
            return None
            
        # Get query information
        queries = protocol_data.get("queries", [])
        if not queries:
            return None
            
        # Analyze the first query (most common case)
        query_name = queries[0].get("name", "")
        query_type = queries[0].get("type", "A")
        
        # Gather metrics
        entropy = protocol_data.get("entropy", 0)
        query_length = protocol_data.get("query_length", 0)
        longest_label = protocol_data.get("longest_label", 0)
        subdomain_count = protocol_data.get("subdomain_count", 0)
        
        # Calculate suspicion score
        score = 0
        indicators = []
        
        # Check entropy (strongest indicator)
        # High entropy suggests encoded/encrypted data
        if entropy >= self.entropy_threshold:
            score += 3
            indicators.append(f"high_entropy ({entropy:.2f} >= {self.entropy_threshold})")
            
        # Check query length
        # Long queries suggest data being packed into DNS
        if query_length >= self.length_threshold:
            score += 2
            indicators.append(f"long_query ({query_length} chars)")
            
        # Check longest label length
        # Very long individual labels suggest encoded data
        if longest_label >= self.label_length_threshold:
            score += 2
            indicators.append(f"long_label ({longest_label} chars)")
            
        # Check subdomain depth
        # Many subdomains can indicate data encoding
        if subdomain_count >= self.subdomain_threshold:
            score += 1
            indicators.append(f"deep_subdomains ({subdomain_count} levels)")
            
        # Check query type
        # TXT and NULL records are commonly used in tunneling
        if query_type in self.SUSPICIOUS_QUERY_TYPES:
            score += 1
            indicators.append(f"suspicious_type ({query_type})")
            
        # Only alert if we have meaningful indicators
        if score < 3:
            return None
            
        # Determine severity based on score
        if score >= 6:
            severity = Severity.HIGH
        elif score >= 4:
            severity = Severity.MEDIUM
        else:
            severity = Severity.LOW
            
        # Build finding metadata
        finding_metadata = {
            "query_name": query_name,
            "query_type": query_type,
            "entropy": entropy,
            "query_length": query_length,
            "longest_label": longest_label,
            "subdomain_count": subdomain_count,
            "suspicion_score": score,
            "indicators": indicators,
        }
        
        # Create custom description with query info
        custom_desc = (
            f"Potential DNS tunneling detected: query '{query_name}' "
            f"has {len(indicators)} suspicious indicators"
        )
        
        return self._create_finding(
            severity=severity,
            metadata=finding_metadata,
            source_ip=protocol_data.get("src_ip"),
            destination_ip=protocol_data.get("dst_ip"),
            custom_description=custom_desc,
        )


class DNSHighFrequencyRule(BaseDetectionRule):
    """
    Detection rule for high-frequency DNS queries to the same domain.
    
    WHY THIS MATTERS:
    -----------------
    DNS tunneling and C2 beaconing often generate many queries to the
    same domain in a short period. This rule tracks query frequency
    and alerts on unusual patterns.
    
    Note: This rule maintains state across packets to track frequency.
    """
    
    DEFAULT_THRESHOLD = 20  # Queries per minute to same domain
    DEFAULT_WINDOW = 60     # Time window in seconds
    
    def __init__(
        self,
        threshold: int = DEFAULT_THRESHOLD,
        window: int = DEFAULT_WINDOW
    ):
        """
        Initialize the high-frequency detection rule.
        
        Args:
            threshold: Number of queries to trigger alert
            window: Time window in seconds
        """
        self.threshold = threshold
        self.window = window
        self._query_counts: Dict[str, list] = {}  # domain -> [timestamps]
        
    @property
    def rule_name(self) -> str:
        return "DNS High Frequency Queries"
    
    @property
    def rule_id(self) -> str:
        return "DNS-002"
    
    @property
    def description(self) -> str:
        return f"Detects unusually high frequency of DNS queries to same domain (>{self.threshold}/{self.window}s)"
    
    @property
    def threat_context(self) -> str:
        return (
            "High-frequency DNS queries to the same domain may indicate DNS tunneling "
            "data transfer or C2 beaconing. Legitimate applications rarely query the "
            "same domain many times per minute unless they are resolving many subdomains."
        )
    
    @property
    def mitre_attack_id(self) -> str:
        return "T1071.004"
    
    def analyze(
        self,
        protocol_data: Dict[str, Any],
        protocol_name: str
    ) -> Optional[DetectionFinding]:
        """
        Track DNS query frequency and alert on high volume.
        """
        if protocol_name != "dns":
            return None
            
        if protocol_data.get("is_response", True):
            return None
            
        queries = protocol_data.get("queries", [])
        if not queries:
            return None
            
        # Extract base domain (last 2-3 labels)
        query_name = queries[0].get("name", "")
        base_domain = self._get_base_domain(query_name)
        
        # Track this query
        timestamp = protocol_data.get("timestamp", 0)
        if base_domain not in self._query_counts:
            self._query_counts[base_domain] = []
            
        self._query_counts[base_domain].append(timestamp)
        
        # Clean old entries
        cutoff = timestamp - self.window
        self._query_counts[base_domain] = [
            ts for ts in self._query_counts[base_domain] if ts > cutoff
        ]
        
        # Check threshold
        count = len(self._query_counts[base_domain])
        if count < self.threshold:
            return None
            
        # Determine severity
        if count >= self.threshold * 3:
            severity = Severity.HIGH
        elif count >= self.threshold * 2:
            severity = Severity.MEDIUM
        else:
            severity = Severity.LOW
            
        return self._create_finding(
            severity=severity,
            metadata={
                "base_domain": base_domain,
                "query_count": count,
                "window_seconds": self.window,
                "threshold": self.threshold,
            },
            source_ip=protocol_data.get("src_ip"),
            destination_ip=protocol_data.get("dst_ip"),
            custom_description=f"High frequency DNS queries: {count} queries to {base_domain} in {self.window}s",
        )
        
    def _get_base_domain(self, domain: str) -> str:
        """Extract base domain from full domain name."""
        parts = domain.split(".")
        if len(parts) <= 2:
            return domain
        # Return last 2 parts (simple heuristic)
        return ".".join(parts[-2:])
