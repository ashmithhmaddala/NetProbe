"""
Beaconing Detection Rule (Stub)
===============================

Detects repetitive communication patterns indicative of C2 beaconing.

WHAT IS BEACONING?
------------------
Beaconing is a pattern where malware periodically "phones home" to a 
command-and-control (C2) server to:
- Check for new commands
- Exfiltrate data in small chunks
- Report system status
- Maintain persistence

DETECTION APPROACH:
-------------------
Beaconing typically exhibits:
1. Regular timing intervals (e.g., every 30 seconds)
2. Consistent destination (same IP/domain)
3. Similar packet sizes
4. Low jitter (variation) in timing

This rule uses statistical analysis to detect:
- Connections with suspiciously regular intervals
- Multiple connections to same destination
- Timing patterns that deviate from human behavior

WHY THIS MATTERS:
-----------------
Beaconing is one of the most reliable indicators of compromise:
- Nearly all RATs and implants beacon
- Legitimate software rarely has such regular patterns
- Early detection can stop data exfiltration

MITRE ATT&CK MAPPING:
---------------------
- T1071: Application Layer Protocol
- T1095: Non-Application Layer Protocol
- T1573: Encrypted Channel

CHALLENGES:
-----------
Modern malware uses jitter to evade detection:
- Random delays added to interval
- Variable packet sizes
- Multiple C2 servers

This rule accounts for some jitter but may need tuning.
"""

from typing import Optional, Dict, Any, List
from collections import defaultdict
import statistics
import time

from .base import BaseDetectionRule, DetectionFinding, Severity


class BeaconingRule(BaseDetectionRule):
    """
    Detection rule for C2 beaconing patterns.
    
    This rule tracks connection patterns over time and alerts when
    it detects suspiciously regular communication intervals.
    
    TODO: Implement full statistical beaconing detection.
    Current status: Partial implementation with timing tracking.
    """
    
    # Minimum connections needed for pattern analysis
    MIN_CONNECTIONS = 10
    
    # Maximum coefficient of variation to consider as beaconing
    # Lower = more regular intervals = more suspicious
    MAX_JITTER_RATIO = 0.2  # 20% variation allowed
    
    # Minimum interval to consider (ignore sub-second traffic)
    MIN_INTERVAL_SECONDS = 5
    
    # Maximum interval to track (1 hour)
    MAX_INTERVAL_SECONDS = 3600
    
    def __init__(self):
        """Initialize the beaconing detection rule with connection tracking."""
        # Track connection timestamps per destination
        # Format: {(src_ip, dst_ip, dst_port): [timestamps]}
        self._connection_times: Dict[tuple, List[float]] = defaultdict(list)
        
        # Track last alert time per destination to avoid alert flooding
        self._last_alert: Dict[tuple, float] = {}
        
    @property
    def rule_name(self) -> str:
        return "Beaconing Detection"
    
    @property
    def rule_id(self) -> str:
        return "NET-001"
    
    @property
    def description(self) -> str:
        return "Detects repetitive communication patterns indicative of C2 beaconing"
    
    @property
    def threat_context(self) -> str:
        return (
            "Command-and-control (C2) beaconing is a pattern where malware periodically "
            "contacts an attacker's server. This regular 'heartbeat' pattern is used by "
            "RATs, botnets, and APT implants. Detection of beaconing can reveal compromised "
            "hosts before significant damage occurs. Common beaconing tools include Cobalt "
            "Strike, Metasploit Meterpreter, and various RAT families."
        )
    
    @property
    def mitre_attack_id(self) -> str:
        return "T1071"  # Application Layer Protocol
    
    @property
    def false_positive_notes(self) -> str:
        return (
            "False positives may occur with: Software update checkers, heartbeat "
            "monitoring services, time synchronization (NTP), legitimate polling "
            "applications, and chat/messaging keepalive connections."
        )
    
    def analyze(
        self,
        protocol_data: Dict[str, Any],
        protocol_name: str
    ) -> Optional[DetectionFinding]:
        """
        Analyze connection timing for beaconing patterns.
        
        This implementation:
        1. Tracks connection times per destination
        2. Calculates inter-arrival times
        3. Computes statistical measures (mean, std dev)
        4. Alerts if pattern is suspiciously regular
        """
        # Get connection identifiers
        src_ip = protocol_data.get("src_ip")
        dst_ip = protocol_data.get("dst_ip")
        timestamp = protocol_data.get("timestamp", time.time())
        
        if not src_ip or not dst_ip:
            return None
            
        # Get port if available (for more specific tracking)
        dst_port = protocol_data.get("dst_port", 0)
        
        # Create connection key
        conn_key = (src_ip, dst_ip, dst_port)
        
        # Record this connection
        self._connection_times[conn_key].append(timestamp)
        
        # Clean old entries (keep last hour only)
        cutoff = timestamp - self.MAX_INTERVAL_SECONDS
        self._connection_times[conn_key] = [
            t for t in self._connection_times[conn_key] if t > cutoff
        ]
        
        # Need minimum connections for analysis
        times = self._connection_times[conn_key]
        if len(times) < self.MIN_CONNECTIONS:
            return None
            
        # Avoid alert flooding - only alert once per destination per 5 minutes
        last_alert = self._last_alert.get(conn_key, 0)
        if timestamp - last_alert < 300:
            return None
            
        # Calculate inter-arrival times
        intervals = []
        for i in range(1, len(times)):
            interval = times[i] - times[i-1]
            if self.MIN_INTERVAL_SECONDS <= interval <= self.MAX_INTERVAL_SECONDS:
                intervals.append(interval)
                
        if len(intervals) < self.MIN_CONNECTIONS - 1:
            return None
            
        # Calculate statistics
        mean_interval = statistics.mean(intervals)
        std_dev = statistics.stdev(intervals) if len(intervals) > 1 else 0
        
        # Calculate coefficient of variation (jitter ratio)
        jitter_ratio = std_dev / mean_interval if mean_interval > 0 else 1
        
        # Check if pattern is suspiciously regular
        if jitter_ratio > self.MAX_JITTER_RATIO:
            return None  # Too much variation, probably not beaconing
            
        # We have a regular pattern - possible beaconing!
        self._last_alert[conn_key] = timestamp
        
        # Determine severity based on regularity
        if jitter_ratio < 0.05:  # Very regular (< 5% variation)
            severity = Severity.HIGH
        elif jitter_ratio < 0.10:  # Regular (< 10% variation)
            severity = Severity.MEDIUM
        else:
            severity = Severity.LOW
            
        return self._create_finding(
            severity=severity,
            metadata={
                "destination": f"{dst_ip}:{dst_port}" if dst_port else dst_ip,
                "connection_count": len(times),
                "mean_interval_seconds": round(mean_interval, 2),
                "std_deviation_seconds": round(std_dev, 2),
                "jitter_ratio": round(jitter_ratio, 4),
                "observation_window_seconds": round(times[-1] - times[0], 2),
            },
            source_ip=src_ip,
            destination_ip=dst_ip,
            custom_description=(
                f"Potential beaconing detected: {len(times)} connections to {dst_ip} "
                f"with {mean_interval:.1f}s average interval (±{jitter_ratio*100:.1f}% jitter)"
            ),
        )
