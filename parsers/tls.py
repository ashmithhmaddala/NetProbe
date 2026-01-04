"""
TLS Protocol Parser
===================

Parses TLS handshake metadata for telemetry analysis.

WHY TLS ANALYSIS MATTERS:
-------------------------
TLS metadata (without decryption) reveals:
1. What hosts are being contacted (via SNI)
2. Client fingerprints (JA3) that can identify malware
3. Unusual cipher suites or TLS versions
4. Certificate anomalies

WHAT WE EXTRACT (Metadata Only):
--------------------------------
- TLS record type and version
- Handshake message types
- SNI (Server Name Indication) - the hostname being connected to
- TLS version negotiated
- Cipher suites offered (for JA3-style fingerprinting)

WHAT WE DO NOT EXTRACT:
-----------------------
- Decrypted application data
- Private keys
- Session keys or tickets
- Certificate private data

The SNI is particularly valuable because it reveals the intended
destination even when traffic is encrypted.
"""

from typing import Optional, Dict, Any, List
from scapy.packet import Packet
from scapy.layers.inet import IP, TCP
import time
import struct
import hashlib

from .base import BaseParser


# TLS constants
TLS_CONTENT_TYPES = {
    20: "change_cipher_spec",
    21: "alert",
    22: "handshake",
    23: "application_data",
}

TLS_HANDSHAKE_TYPES = {
    0: "hello_request",
    1: "client_hello",
    2: "server_hello",
    4: "new_session_ticket",
    11: "certificate",
    12: "server_key_exchange",
    13: "certificate_request",
    14: "server_hello_done",
    15: "certificate_verify",
    16: "client_key_exchange",
    20: "finished",
}

TLS_VERSIONS = {
    0x0300: "SSL 3.0",
    0x0301: "TLS 1.0",
    0x0302: "TLS 1.1",
    0x0303: "TLS 1.2",
    0x0304: "TLS 1.3",
}


class TLSParser(BaseParser):
    """
    Parser for TLS handshake metadata.
    
    Extracts connection metadata from TLS handshakes including:
    - SNI (Server Name Indication)
    - TLS version
    - Handshake type
    - Basic JA3-style fingerprinting data
    """
    
    @property
    def protocol_name(self) -> str:
        return "tls"
    
    def can_parse(self, packet: Packet) -> bool:
        """
        Check if packet contains TLS data.
        
        We look for:
        - TCP port 443 (or other common TLS ports)
        - Payload starting with TLS record header pattern
        """
        if TCP not in packet:
            return False
            
        tcp = packet[TCP]
        
        # Check for common TLS ports
        if tcp.dport not in (443, 8443, 993, 995, 465) and tcp.sport not in (443, 8443, 993, 995, 465):
            return False
            
        # Check if there's payload that looks like TLS
        payload = bytes(tcp.payload) if tcp.payload else b''
        if len(payload) < 5:
            return False
            
        # TLS record starts with content type (20-23) and version
        content_type = payload[0]
        if content_type not in (20, 21, 22, 23):
            return False
            
        # Check version bytes (0x0300 - 0x0304 typically)
        if payload[1] != 0x03:
            return False
        if payload[2] not in (0x00, 0x01, 0x02, 0x03, 0x04):
            return False
            
        return True
    
    def parse(self, packet: Packet) -> Optional[Dict[str, Any]]:
        """
        Extract TLS handshake metadata from packet.
        """
        metadata = {
            "timestamp": time.time(),
            "protocol": "tls",
        }
        
        # Extract IP addresses
        if IP in packet:
            metadata["src_ip"] = packet[IP].src
            metadata["dst_ip"] = packet[IP].dst
            
        # Extract ports
        tcp = packet[TCP]
        metadata["src_port"] = tcp.sport
        metadata["dst_port"] = tcp.dport
        
        # Parse TLS record
        payload = bytes(tcp.payload) if tcp.payload else b''
        if len(payload) < 5:
            return None
            
        # Parse TLS record header
        content_type = payload[0]
        version = (payload[1] << 8) | payload[2]
        record_length = (payload[3] << 8) | payload[4]
        
        metadata["content_type"] = TLS_CONTENT_TYPES.get(content_type, f"unknown({content_type})")
        metadata["record_version"] = TLS_VERSIONS.get(version, f"0x{version:04x}")
        metadata["record_length"] = record_length
        
        # If it's a handshake, parse further
        if content_type == 22 and len(payload) > 5:
            self._parse_handshake(payload[5:], metadata)
            
        return metadata
    
    def _parse_handshake(self, data: bytes, metadata: Dict[str, Any]) -> None:
        """
        Parse TLS handshake message.
        """
        if len(data) < 4:
            return
            
        handshake_type = data[0]
        handshake_length = (data[1] << 16) | (data[2] << 8) | data[3]
        
        metadata["handshake_type"] = TLS_HANDSHAKE_TYPES.get(handshake_type, f"unknown({handshake_type})")
        metadata["handshake_length"] = handshake_length
        
        # Parse Client Hello specifically (most interesting for threat detection)
        if handshake_type == 1:  # Client Hello
            self._parse_client_hello(data[4:], metadata)
        elif handshake_type == 2:  # Server Hello
            self._parse_server_hello(data[4:], metadata)
    
    def _parse_client_hello(self, data: bytes, metadata: Dict[str, Any]) -> None:
        """
        Parse TLS Client Hello message.
        
        This extracts:
        - Client TLS version
        - SNI (Server Name Indication)
        - Cipher suites offered
        - Extensions present
        """
        if len(data) < 38:
            return
            
        # Client version (2 bytes)
        client_version = (data[0] << 8) | data[1]
        metadata["client_version"] = TLS_VERSIONS.get(client_version, f"0x{client_version:04x}")
        
        # Random (32 bytes) - skip
        # Session ID length (1 byte) at offset 34
        offset = 34
        if len(data) <= offset:
            return
            
        session_id_length = data[offset]
        offset += 1 + session_id_length
        
        if len(data) <= offset + 2:
            return
            
        # Cipher suites
        cipher_suites_length = (data[offset] << 8) | data[offset + 1]
        offset += 2
        
        cipher_suites = []
        cipher_end = offset + cipher_suites_length
        while offset + 2 <= cipher_end and offset + 2 <= len(data):
            cipher = (data[offset] << 8) | data[offset + 1]
            cipher_suites.append(f"0x{cipher:04x}")
            offset += 2
            
        metadata["cipher_suites_count"] = len(cipher_suites)
        # Store first few cipher suites (for fingerprinting)
        metadata["cipher_suites_sample"] = cipher_suites[:5]
        
        offset = cipher_end
        if len(data) <= offset + 1:
            return
            
        # Compression methods
        compression_length = data[offset]
        offset += 1 + compression_length
        
        if len(data) <= offset + 2:
            return
            
        # Extensions
        extensions_length = (data[offset] << 8) | data[offset + 1]
        offset += 2
        
        extensions_end = offset + extensions_length
        extensions_found = []
        
        while offset + 4 <= extensions_end and offset + 4 <= len(data):
            ext_type = (data[offset] << 8) | data[offset + 1]
            ext_length = (data[offset + 2] << 8) | data[offset + 3]
            offset += 4
            
            extensions_found.append(ext_type)
            
            # Parse SNI extension (type 0)
            if ext_type == 0 and ext_length > 0:
                self._parse_sni_extension(data[offset:offset + ext_length], metadata)
                
            offset += ext_length
            
        metadata["extensions_count"] = len(extensions_found)
        
        # Calculate simple JA3-like fingerprint hash
        if cipher_suites and extensions_found:
            ja3_string = f"{client_version}-{','.join(cipher_suites)}-{','.join(str(e) for e in extensions_found)}"
            metadata["fingerprint_hash"] = hashlib.md5(ja3_string.encode()).hexdigest()[:16]
    
    def _parse_server_hello(self, data: bytes, metadata: Dict[str, Any]) -> None:
        """
        Parse TLS Server Hello message.
        """
        if len(data) < 38:
            return
            
        # Server version
        server_version = (data[0] << 8) | data[1]
        metadata["server_version"] = TLS_VERSIONS.get(server_version, f"0x{server_version:04x}")
        
        # Session ID length at offset 34
        offset = 34
        if len(data) <= offset:
            return
            
        session_id_length = data[offset]
        offset += 1 + session_id_length
        
        if len(data) <= offset + 2:
            return
            
        # Selected cipher suite
        selected_cipher = (data[offset] << 8) | data[offset + 1]
        metadata["selected_cipher"] = f"0x{selected_cipher:04x}"
    
    def _parse_sni_extension(self, data: bytes, metadata: Dict[str, Any]) -> None:
        """
        Parse Server Name Indication extension.
        
        SNI tells us which hostname the client is trying to connect to,
        even though the traffic is encrypted. This is valuable for:
        - Identifying C2 domains
        - Detecting connections to suspicious hosts
        - Correlating with DNS queries
        """
        if len(data) < 5:
            return
            
        # SNI list length (2 bytes)
        sni_list_length = (data[0] << 8) | data[1]
        offset = 2
        
        if len(data) < offset + 3:
            return
            
        # Name type (1 byte) - 0 = hostname
        name_type = data[offset]
        offset += 1
        
        if name_type != 0:  # We only care about hostnames
            return
            
        # Name length (2 bytes)
        name_length = (data[offset] << 8) | data[offset + 1]
        offset += 2
        
        if len(data) < offset + name_length:
            return
            
        # Extract the hostname
        try:
            hostname = data[offset:offset + name_length].decode('utf-8', errors='ignore')
            metadata["sni"] = hostname
        except:
            pass
