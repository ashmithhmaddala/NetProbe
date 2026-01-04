"""
DNS Protocol Parser
===================

Parses DNS query and response metadata for telemetry analysis.

WHY DNS ANALYSIS MATTERS:
-------------------------
DNS is frequently abused by attackers because:
1. It's almost always allowed through firewalls
2. It can carry encoded data in query names (DNS tunneling)
3. It reveals what hosts a machine is communicating with
4. Malware often uses DNS for C2 (Command & Control) beaconing

WHAT WE EXTRACT (Metadata Only):
--------------------------------
- Query name (the domain being looked up)
- Query type (A, AAAA, TXT, MX, etc.)
- Response code (NOERROR, NXDOMAIN, etc.)
- Transaction ID
- Query/Response flags
- Timestamp

WHAT WE DON'T EXTRACT:
----------------------
- Record data content (we note its presence, not content)
- This is metadata analysis, not content inspection

THREAT INDICATORS THIS ENABLES:
-------------------------------
1. DNS Tunneling: Long, high-entropy subdomains
2. DGA (Domain Generation Algorithm): Random-looking domains
3. C2 Beaconing: Regular DNS queries to suspicious domains
4. Data Exfiltration: Large TXT record queries
"""

from typing import Optional, Dict, Any, List
from scapy.packet import Packet
from scapy.layers.inet import IP, UDP
from scapy.layers.dns import DNS, DNSQR, DNSRR
import math
import time

from .base import BaseParser


class DNSParser(BaseParser):
    """
    Parser for DNS protocol metadata.
    
    Extracts query and response information from DNS packets
    for downstream analysis by detection rules.
    """
    
    @property
    def protocol_name(self) -> str:
        return "dns"
    
    def can_parse(self, packet: Packet) -> bool:
        """
        Check if packet contains DNS layer.
        
        We look for both standard DNS (UDP/53) and DNS over TCP.
        """
        return DNS in packet
    
    def parse(self, packet: Packet) -> Optional[Dict[str, Any]]:
        """
        Extract DNS metadata from packet.
        
        Returns structured data about the DNS query/response
        suitable for threat detection analysis.
        """
        dns_layer = packet[DNS]
        
        # Basic packet metadata
        metadata = {
            "timestamp": time.time(),
            "transaction_id": dns_layer.id,
            "is_response": dns_layer.qr == 1,  # QR=0 is query, QR=1 is response
            "opcode": dns_layer.opcode,
            "flags": self._extract_flags(dns_layer),
        }
        
        # Extract IP addresses if available
        if IP in packet:
            metadata["src_ip"] = packet[IP].src
            metadata["dst_ip"] = packet[IP].dst
            
        # Extract query information
        if dns_layer.qd:  # Query section exists
            query_info = self._parse_query_section(dns_layer)
            metadata["queries"] = query_info
            
            # Calculate entropy metrics for the first query (most common case)
            if query_info:
                first_query = query_info[0]["name"]
                metadata["query_length"] = len(first_query)
                metadata["subdomain_count"] = first_query.count(".")
                metadata["entropy"] = self._calculate_entropy(first_query)
                metadata["longest_label"] = self._get_longest_label_length(first_query)
                
        # Response code (for responses)
        if metadata["is_response"]:
            metadata["response_code"] = self._get_rcode_name(dns_layer.rcode)
            metadata["answer_count"] = dns_layer.ancount
            metadata["authority_count"] = dns_layer.nscount
            metadata["additional_count"] = dns_layer.arcount
            
            # Note: We don't extract actual record DATA, just counts and types
            if dns_layer.an:
                metadata["answer_types"] = self._get_answer_types(dns_layer)
                
        return metadata
    
    def _extract_flags(self, dns_layer) -> Dict[str, bool]:
        """
        Extract DNS header flags.
        
        These flags can indicate suspicious behavior:
        - AA (Authoritative): Was the response authoritative?
        - TC (Truncated): Was the message truncated?
        - RD (Recursion Desired): Client wants recursive resolution
        - RA (Recursion Available): Server supports recursion
        """
        return {
            "authoritative": bool(dns_layer.aa),
            "truncated": bool(dns_layer.tc),
            "recursion_desired": bool(dns_layer.rd),
            "recursion_available": bool(dns_layer.ra),
        }
    
    def _parse_query_section(self, dns_layer) -> List[Dict[str, Any]]:
        """
        Extract query names and types.
        
        Most DNS packets have a single query, but the protocol
        supports multiple queries per packet.
        """
        queries = []
        
        # Handle single query (most common)
        if dns_layer.qd:
            qname = dns_layer.qd.qname.decode() if isinstance(dns_layer.qd.qname, bytes) else str(dns_layer.qd.qname)
            # Remove trailing dot if present
            qname = qname.rstrip(".")
            
            queries.append({
                "name": qname,
                "type": self._get_qtype_name(dns_layer.qd.qtype),
                "type_id": dns_layer.qd.qtype,
                "class": dns_layer.qd.qclass,
            })
            
        return queries
    
    def _get_qtype_name(self, qtype: int) -> str:
        """
        Convert DNS query type number to name.
        
        Certain query types are more suspicious:
        - TXT: Often used in DNS tunneling (can carry arbitrary data)
        - NULL: Rarely legitimate, often tunneling
        - MX: Sometimes abused for data exfiltration
        """
        type_map = {
            1: "A",        # IPv4 address
            2: "NS",       # Nameserver
            5: "CNAME",    # Canonical name
            6: "SOA",      # Start of authority
            12: "PTR",     # Pointer (reverse DNS)
            15: "MX",      # Mail exchange
            16: "TXT",     # Text record - OFTEN USED IN TUNNELING
            28: "AAAA",    # IPv6 address
            33: "SRV",     # Service
            35: "NAPTR",   # Naming authority pointer
            255: "ANY",    # Any record type - Can be suspicious
            10: "NULL",    # NULL record - OFTEN USED IN TUNNELING
        }
        return type_map.get(qtype, f"TYPE{qtype}")
    
    def _get_rcode_name(self, rcode: int) -> str:
        """Convert DNS response code to name."""
        rcode_map = {
            0: "NOERROR",   # Success
            1: "FORMERR",   # Format error
            2: "SERVFAIL",  # Server failure
            3: "NXDOMAIN",  # Non-existent domain
            4: "NOTIMP",    # Not implemented
            5: "REFUSED",   # Query refused
        }
        return rcode_map.get(rcode, f"RCODE{rcode}")
    
    def _get_answer_types(self, dns_layer) -> List[str]:
        """
        Get list of record types in the answer section.
        
        We only extract the TYPES of answers, not the actual data.
        This maintains our metadata-only approach.
        """
        types = []
        rr = dns_layer.an
        
        while rr:
            if hasattr(rr, 'type'):
                types.append(self._get_qtype_name(rr.type))
            rr = rr.payload if hasattr(rr, 'payload') and isinstance(rr.payload, DNSRR) else None
            
        return types
    
    def _calculate_entropy(self, domain: str) -> float:
        """
        Calculate Shannon entropy of a domain name.
        
        WHY ENTROPY MATTERS:
        --------------------
        Normal domain names have predictable patterns (words, numbers).
        DNS tunneling often uses base64 or hex encoding, which produces
        high entropy (more randomness).
        
        Entropy thresholds (approximate):
        - < 3.0: Normal domain (google.com, example.org)
        - 3.0-4.0: Possibly suspicious
        - > 4.0: Likely encoded data (tunneling indicator)
        
        Note: This is a heuristic, not definitive proof.
        """
        if not domain:
            return 0.0
            
        # Remove dots for entropy calculation (we want character distribution)
        chars = domain.replace(".", "")
        if not chars:
            return 0.0
            
        # Count character frequencies
        freq = {}
        for char in chars:
            freq[char] = freq.get(char, 0) + 1
            
        # Calculate Shannon entropy
        entropy = 0.0
        length = len(chars)
        for count in freq.values():
            probability = count / length
            entropy -= probability * math.log2(probability)
            
        return round(entropy, 3)
    
    def _get_longest_label_length(self, domain: str) -> int:
        """
        Get the length of the longest label (subdomain part).
        
        WHY THIS MATTERS:
        -----------------
        DNS tunneling often packs data into long subdomain labels.
        Normal subdomains are typically < 20 characters.
        Encoded tunneling data often creates labels of 30-63 characters.
        """
        labels = domain.split(".")
        return max(len(label) for label in labels) if labels else 0
