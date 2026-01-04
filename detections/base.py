"""
Base Detection Rule
===================

Abstract base class for all detection rules in the telemetry analyzer.

Detection Rule Design Philosophy:
---------------------------------
1. HEURISTIC-BASED: Rules use statistical patterns, not signatures
2. CONTEXTUAL: Consider multiple factors before alerting
3. TUNABLE: Thresholds should be adjustable for different environments
4. DOCUMENTED: Each rule must explain what threat it detects and why

Detection Confidence Levels:
----------------------------
- LOW: Single weak indicator, likely benign
- MEDIUM: Multiple indicators or one strong indicator
- HIGH: Strong evidence of suspicious activity
- CRITICAL: Near-certain malicious activity

False Positive Considerations:
------------------------------
Every rule should document known false positive scenarios.
Security research environments may see higher false positives.
"""

from abc import ABC, abstractmethod
from typing import Optional, Dict, Any, List
from dataclasses import dataclass
from enum import Enum
import time


class Severity(Enum):
    """Severity levels for detection findings."""
    INFO = "info"           # Informational, not necessarily suspicious
    LOW = "low"             # Weak indicator, likely benign
    MEDIUM = "medium"       # Notable activity, worth investigating
    HIGH = "high"           # Strong indicator of suspicious activity
    CRITICAL = "critical"   # Near-certain malicious activity


@dataclass
class DetectionFinding:
    """
    Structured representation of a detection finding.
    
    This is what gets logged and sent to SIEM systems.
    """
    timestamp: float
    rule_name: str
    rule_id: str
    severity: Severity
    description: str
    source_ip: Optional[str]
    destination_ip: Optional[str]
    metadata: Dict[str, Any]
    threat_context: str
    mitre_attack: Optional[str] = None  # MITRE ATT&CK technique ID
    false_positive_notes: Optional[str] = None
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert finding to dictionary for JSON serialization."""
        return {
            "timestamp": self.timestamp,
            "event_type": "detection",
            "rule_name": self.rule_name,
            "rule_id": self.rule_id,
            "severity": self.severity.value,
            "description": self.description,
            "source_ip": self.source_ip,
            "destination_ip": self.destination_ip,
            "metadata": self.metadata,
            "threat_context": self.threat_context,
            "mitre_attack": self.mitre_attack,
            "false_positive_notes": self.false_positive_notes,
        }


class BaseDetectionRule(ABC):
    """
    Abstract base class for detection rules.
    
    All detection rules must implement:
    - analyze(): Process parsed protocol data and generate findings
    - Various metadata properties for documentation
    """
    
    @property
    @abstractmethod
    def rule_name(self) -> str:
        """Human-readable name for the rule."""
        pass
    
    @property
    @abstractmethod
    def rule_id(self) -> str:
        """Unique identifier for the rule (e.g., 'DNS-001')."""
        pass
    
    @property
    @abstractmethod
    def description(self) -> str:
        """Brief description of what the rule detects."""
        pass
    
    @property
    @abstractmethod
    def threat_context(self) -> str:
        """Explanation of the real-world threat this rule addresses."""
        pass
    
    @property
    def mitre_attack_id(self) -> Optional[str]:
        """MITRE ATT&CK technique ID if applicable."""
        return None
    
    @property
    def false_positive_notes(self) -> Optional[str]:
        """Known false positive scenarios."""
        return None
    
    @abstractmethod
    def analyze(
        self,
        protocol_data: Dict[str, Any],
        protocol_name: str
    ) -> Optional[DetectionFinding]:
        """
        Analyze parsed protocol data for suspicious patterns.
        
        Args:
            protocol_data: Metadata extracted by a protocol parser
            protocol_name: Name of the protocol (e.g., 'dns', 'http')
            
        Returns:
            DetectionFinding if suspicious activity detected, None otherwise
        """
        pass
    
    def _create_finding(
        self,
        severity: Severity,
        metadata: Dict[str, Any],
        source_ip: Optional[str] = None,
        destination_ip: Optional[str] = None,
        custom_description: Optional[str] = None
    ) -> DetectionFinding:
        """
        Helper to create a standardized detection finding.
        
        Args:
            severity: Severity level of the finding
            metadata: Protocol-specific metadata relevant to the finding
            source_ip: Source IP address if available
            destination_ip: Destination IP address if available
            custom_description: Override default description if needed
        """
        return DetectionFinding(
            timestamp=time.time(),
            rule_name=self.rule_name,
            rule_id=self.rule_id,
            severity=severity,
            description=custom_description or self.description,
            source_ip=source_ip,
            destination_ip=destination_ip,
            metadata=metadata,
            threat_context=self.threat_context,
            mitre_attack=self.mitre_attack_id,
            false_positive_notes=self.false_positive_notes,
        )


class DetectionEngine:
    """
    Engine for running packets through multiple detection rules.
    
    The detection engine:
    1. Maintains a registry of active detection rules
    2. Routes parsed protocol data to relevant rules
    3. Collects and reports findings
    """
    
    def __init__(self):
        self._rules: List[BaseDetectionRule] = []
        self._findings_callback = None
        
    def register_rule(self, rule: BaseDetectionRule) -> None:
        """
        Register a detection rule.
        
        Args:
            rule: Detection rule instance to register
        """
        self._rules.append(rule)
        
    def set_findings_callback(self, callback) -> None:
        """
        Set callback for when findings are generated.
        
        Args:
            callback: Function(DetectionFinding) -> None
        """
        self._findings_callback = callback
        
    def analyze(self, parsed_data: Dict[str, Dict[str, Any]]) -> List[DetectionFinding]:
        """
        Run all detection rules against parsed protocol data.
        
        Args:
            parsed_data: Dictionary mapping protocol names to their parsed metadata
            
        Returns:
            List of DetectionFinding objects for any triggered rules
        """
        findings = []
        
        for protocol_name, protocol_data in parsed_data.items():
            for rule in self._rules:
                try:
                    finding = rule.analyze(protocol_data, protocol_name)
                    if finding:
                        findings.append(finding)
                        if self._findings_callback:
                            self._findings_callback(finding)
                except Exception as e:
                    # Log but don't crash on rule errors
                    print(f"[!] Detection rule error ({rule.rule_id}): {e}")
                    
        return findings
    
    @property
    def registered_rules(self) -> List[str]:
        """List all registered rule IDs."""
        return [rule.rule_id for rule in self._rules]
