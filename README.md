# NetProbe

**Network Telemetry Analyzer for Security Research**

NetProbe is a passive network analysis tool designed for security researchers, penetration testers, and SOC analysts. It captures and analyzes network metadata to detect suspicious patterns such as DNS tunneling, C2 beaconing, and cleartext credential transmission.

The tool focuses exclusively on protocol metadata, not payload inspection, making it suitable for environments where privacy compliance is a concern.

---

## Legal Notice

This software is intended for authorized security testing and research only.

**Permitted use:**
- Traffic analysis on networks you own
- Authorized penetration testing engagements
- Security research in controlled lab environments
- Educational purposes

**You are responsible for ensuring compliance with all applicable laws in your jurisdiction.**

---

## Overview

Modern network attacks often abuse legitimate protocols to evade detection. DNS tunneling tools like iodine and dnscat2 encode data in DNS queries. Command-and-control frameworks beacon at regular intervals. Legacy systems still transmit credentials in cleartext.

NetProbe identifies these patterns through heuristic analysis of protocol metadata:

- **DNS Tunneling Detection**: Identifies high-entropy domain names, unusually long queries, and suspicious record types (TXT, NULL) that commonly indicate data exfiltration or C2 channels.

- **Beaconing Analysis**: Tracks connection timing patterns to detect the regular intervals characteristic of implant check-ins.

- **Cleartext Authentication**: Flags HTTP Basic Authentication and similar credentials transmitted without encryption.

All detections include MITRE ATT&CK mappings and structured output suitable for SIEM ingestion.

---

## Installation

### Linux (Kali, Debian, Ubuntu)

```bash
git clone https://github.com/ashmithhmaddala/netprobe.git
cd netprobe
sudo bash install.sh
```

The installer handles dependencies automatically. For manual installation:

```bash
sudo apt install python3 python3-pip libpcap-dev
pip3 install scapy
```

### Windows

1. Install Python 3.8+ from python.org
2. Install Npcap from https://npcap.com (enable WinPcap compatibility mode)
3. Install dependencies:

```powershell
pip install scapy
```

### Verification

```bash
sudo netprobe --version
sudo netprobe --list-interfaces
```

---

## Usage

### Basic Capture

```bash
# Capture on eth0 for 60 seconds
sudo netprobe -i eth0 -d 60

# Capture with JSON logging to file
sudo netprobe -i eth0 -d 300 -o ./logs

# DNS traffic only
sudo netprobe -i eth0 -f "port 53" -d 120
```

### Offline Analysis

```bash
# Analyze existing packet capture
netprobe -r suspicious_traffic.pcap

# Save live capture for later analysis
sudo netprobe -i eth0 -w capture.pcap -d 60
```

### Output Control

```bash
# Verbose output (includes query details)
sudo netprobe -i eth0 -vv

# Quiet mode (detections only)
sudo netprobe -i eth0 -q

# Disable colors (for logging/piping)
sudo netprobe -i eth0 --no-color
```

---

## Detection Rules

### DNS-001: DNS Tunneling

Identifies encoded data in DNS queries based on:

| Indicator | Threshold | Weight |
|-----------|-----------|--------|
| Shannon entropy | >= 3.5 | High |
| Query length | >= 50 chars | Medium |
| Label length | >= 30 chars | Medium |
| Subdomain depth | >= 4 levels | Low |
| Record type | TXT, NULL, ANY | Low |

**MITRE ATT&CK**: T1071.004 (Application Layer Protocol: DNS)

**Known false positives**: CDN domains with hash-based subdomains, DKIM/SPF records, some cloud service providers.

### DNS-002: High-Frequency Queries

Flags rapid DNS queries to the same domain, which may indicate tunneling data transfer or beacon activity.

**Threshold**: 20+ queries to same base domain within 60 seconds.

### HTTP-001: Cleartext Authentication

Detects HTTP Basic Authentication headers transmitted without TLS protection.

**MITRE ATT&CK**: T1040 (Network Sniffing)

### NET-001: Beaconing Detection

Identifies connections with suspiciously regular timing intervals using statistical analysis of inter-arrival times.

**MITRE ATT&CK**: T1071 (Application Layer Protocol)

---

## Output Format

Findings are logged as JSON Lines, suitable for ingestion by Splunk, Elasticsearch, or similar platforms:

```json
{
  "timestamp": "2026-01-04T14:32:15.847293+00:00",
  "event_type": "detection",
  "rule_name": "DNS Tunneling Detection",
  "rule_id": "DNS-001",
  "severity": "medium",
  "source_ip": "192.168.1.105",
  "destination_ip": "8.8.8.8",
  "metadata": {
    "query_name": "aGVsbG8gd29ybGQgdGhpcw.exfil.example.com",
    "query_type": "TXT",
    "entropy": 4.21,
    "query_length": 52,
    "indicators": ["high_entropy", "long_query", "suspicious_type"]
  },
  "threat_context": "DNS tunneling is used for data exfiltration and C2 communication.",
  "mitre_attack": "T1071.004"
}
```

---

## Architecture

```
netprobe/
├── netprobe.py              Main entry point
├── core/
│   ├── capture.py           Scapy-based packet capture
│   └── logger.py            JSON logging for SIEM integration
├── parsers/
│   ├── base.py              Parser interface
│   ├── dns.py               DNS metadata extraction
│   ├── http.py              HTTP header analysis
│   └── tls.py               TLS handshake parsing
└── detections/
    ├── base.py              Detection rule framework
    ├── dns_tunneling.py     DNS exfiltration detection
    ├── cleartext_auth.py    Credential exposure detection
    └── beaconing.py         C2 timing analysis
```

The modular design allows straightforward extension. New parsers inherit from `BaseParser`; new detection rules inherit from `BaseDetectionRule`.

---

## Extending NetProbe

### Adding a Detection Rule

```python
from detections.base import BaseDetectionRule, DetectionFinding, Severity

class SuspiciousUserAgent(BaseDetectionRule):
    
    @property
    def rule_name(self):
        return "Suspicious User-Agent"
    
    @property
    def rule_id(self):
        return "HTTP-002"
    
    @property
    def description(self):
        return "Detects known malicious user-agent strings"
    
    @property
    def threat_context(self):
        return "Malware often uses distinctive user-agent strings for C2 communication."
    
    @property
    def mitre_attack_id(self):
        return "T1071.001"
    
    def analyze(self, protocol_data, protocol_name):
        if protocol_name != "http":
            return None
        
        user_agent = protocol_data.get("user_agent", "")
        if self._is_suspicious(user_agent):
            return self._create_finding(
                severity=Severity.HIGH,
                metadata={"user_agent": user_agent},
                source_ip=protocol_data.get("src_ip"),
                destination_ip=protocol_data.get("dst_ip"),
            )
        return None
```

Register the rule in the detection engine initialization.

---

## Requirements

| Component | Requirement |
|-----------|-------------|
| Python | 3.8 or later |
| Scapy | 2.5.0 or later |
| Packet capture | libpcap (Linux/macOS) or Npcap (Windows) |
| Privileges | root/Administrator for live capture |

---

## Limitations

- HTTP and TLS parsers are partially implemented (contributions welcome)
- Beaconing detection requires sufficient traffic volume for statistical analysis
- Entropy-based detection can produce false positives on legitimate encoded content

---

## References

- MITRE ATT&CK: https://attack.mitre.org/
- DNS Tunneling techniques: https://attack.mitre.org/techniques/T1071/004/
- Scapy documentation: https://scapy.readthedocs.io/

---

## Author

**Ashmith Maddala**

GitHub: [github.com/ashmithhmaddala](https://github.com/ashmithhmaddala)

---

## License

MIT License. See [LICENSE](LICENSE) for details.

This software is provided for legitimate security research. The author assumes no liability for misuse.
