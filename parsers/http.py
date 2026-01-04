"""
HTTP Protocol Parser
====================

Parses HTTP request/response metadata for telemetry analysis.

WHY HTTP ANALYSIS MATTERS:
--------------------------
HTTP traffic can reveal:
1. Cleartext authentication (Basic auth headers)
2. Suspicious user agents (known malware signatures)
3. Unusual HTTP methods or paths
4. Command and Control communications
5. Data exfiltration over HTTP

WHAT WE EXTRACT (Metadata Only):
--------------------------------
- Request method (GET, POST, etc.)
- Request path/URL
- Host header
- User-Agent header
- Content-Type header
- Authorization header PRESENCE (not the actual credentials)
- Response status codes
- Content-Length (size indicator)

WHAT WE DO NOT EXTRACT:
-----------------------
- Request/response bodies
- Cookie values (privacy)
- Actual authentication credentials
- POST data content
- Session tokens

This approach allows threat detection while respecting privacy.
"""

from typing import Optional, Dict, Any
from scapy.packet import Packet
from scapy.layers.inet import IP, TCP
import time
import re

from .base import BaseParser

# Try to import Scapy HTTP layers (may not be available in all versions)
try:
    from scapy.layers.http import HTTP, HTTPRequest, HTTPResponse
    HAS_HTTP_LAYER = True
except ImportError:
    HAS_HTTP_LAYER = False
    HTTP = None
    HTTPRequest = None
    HTTPResponse = None


class HTTPParser(BaseParser):
    """
    Parser for HTTP protocol metadata.
    
    Extracts header information from HTTP traffic for security analysis.
    Uses both Scapy's HTTP layer (when available) and raw payload parsing.
    """
    
    # HTTP methods we recognize
    HTTP_METHODS = {b'GET', b'POST', b'PUT', b'DELETE', b'HEAD', b'OPTIONS', b'PATCH', b'CONNECT', b'TRACE'}
    
    @property
    def protocol_name(self) -> str:
        return "http"
    
    def can_parse(self, packet: Packet) -> bool:
        """
        Check if packet contains HTTP data.
        
        We check for:
        1. Scapy HTTP layer (if available)
        2. TCP port 80 with payload that looks like HTTP
        """
        # Check Scapy HTTP layer first
        if HAS_HTTP_LAYER and HTTP in packet:
            return True
            
        # Check for TCP on port 80 with HTTP-like payload
        if TCP in packet:
            tcp = packet[TCP]
            if tcp.dport == 80 or tcp.sport == 80:
                # Check if there's payload
                payload = bytes(tcp.payload) if tcp.payload else b''
                if len(payload) > 0:
                    # Check for HTTP request (starts with method)
                    for method in self.HTTP_METHODS:
                        if payload.startswith(method + b' '):
                            return True
                    # Check for HTTP response (starts with HTTP/)
                    if payload.startswith(b'HTTP/'):
                        return True
        return False
    
    def parse(self, packet: Packet) -> Optional[Dict[str, Any]]:
        """
        Extract HTTP metadata from packet.
        """
        metadata = {
            "timestamp": time.time(),
            "protocol": "http",
        }
        
        # Extract IP addresses
        if IP in packet:
            metadata["src_ip"] = packet[IP].src
            metadata["dst_ip"] = packet[IP].dst
            
        # Extract ports
        if TCP in packet:
            metadata["src_port"] = packet[TCP].sport
            metadata["dst_port"] = packet[TCP].dport
            
        # Try Scapy HTTP layer first
        if HAS_HTTP_LAYER and HTTPRequest in packet:
            self._parse_http_request_layer(packet[HTTPRequest], metadata)
        elif HAS_HTTP_LAYER and HTTPResponse in packet:
            self._parse_http_response_layer(packet[HTTPResponse], metadata)
        elif TCP in packet:
            # Fall back to raw payload parsing
            payload = bytes(packet[TCP].payload) if packet[TCP].payload else b''
            if payload:
                self._parse_raw_http(payload, metadata)
                
        return metadata if len(metadata) > 4 else None  # Only return if we parsed something useful
    
    def _parse_http_request_layer(self, http, metadata: Dict[str, Any]) -> None:
        """Parse using Scapy's HTTPRequest layer."""
        metadata["type"] = "request"
        
        if hasattr(http, 'Method') and http.Method:
            metadata["method"] = self._decode_bytes(http.Method)
            
        if hasattr(http, 'Path') and http.Path:
            metadata["path"] = self._decode_bytes(http.Path)
            
        if hasattr(http, 'Host') and http.Host:
            metadata["host"] = self._decode_bytes(http.Host)
            
        if hasattr(http, 'User_Agent') and http.User_Agent:
            metadata["user_agent"] = self._decode_bytes(http.User_Agent)
            
        if hasattr(http, 'Content_Type') and http.Content_Type:
            metadata["content_type"] = self._decode_bytes(http.Content_Type)
            
        if hasattr(http, 'Content_Length') and http.Content_Length:
            metadata["content_length"] = self._decode_bytes(http.Content_Length)
            
        # Check for Authorization header - note presence only, not value
        if hasattr(http, 'Authorization') and http.Authorization:
            auth_value = self._decode_bytes(http.Authorization)
            metadata["has_auth_header"] = True
            # Only extract the auth type (Basic, Bearer, etc.), not the credentials
            if ' ' in auth_value:
                metadata["auth_type"] = auth_value.split()[0]
            else:
                metadata["auth_type"] = "unknown"
        else:
            metadata["has_auth_header"] = False
            
    def _parse_http_response_layer(self, http, metadata: Dict[str, Any]) -> None:
        """Parse using Scapy's HTTPResponse layer."""
        metadata["type"] = "response"
        
        if hasattr(http, 'Status_Code') and http.Status_Code:
            metadata["status_code"] = self._decode_bytes(http.Status_Code)
            
        if hasattr(http, 'Reason_Phrase') and http.Reason_Phrase:
            metadata["reason"] = self._decode_bytes(http.Reason_Phrase)
            
        if hasattr(http, 'Content_Type') and http.Content_Type:
            metadata["content_type"] = self._decode_bytes(http.Content_Type)
            
        if hasattr(http, 'Content_Length') and http.Content_Length:
            metadata["content_length"] = self._decode_bytes(http.Content_Length)
            
        if hasattr(http, 'Server') and http.Server:
            metadata["server"] = self._decode_bytes(http.Server)
    
    def _parse_raw_http(self, payload: bytes, metadata: Dict[str, Any]) -> None:
        """
        Parse HTTP from raw TCP payload.
        
        Used when Scapy HTTP layer is not available or doesn't parse correctly.
        """
        try:
            # Split headers from body (we only care about headers)
            if b'\r\n\r\n' in payload:
                headers_raw = payload.split(b'\r\n\r\n')[0]
            else:
                headers_raw = payload
                
            lines = headers_raw.split(b'\r\n')
            if not lines:
                return
                
            first_line = lines[0].decode('utf-8', errors='ignore')
            
            # Check if it's a request or response
            if first_line.startswith('HTTP/'):
                # Response: HTTP/1.1 200 OK
                metadata["type"] = "response"
                parts = first_line.split(' ', 2)
                if len(parts) >= 2:
                    metadata["http_version"] = parts[0]
                    metadata["status_code"] = parts[1]
                if len(parts) >= 3:
                    metadata["reason"] = parts[2]
            else:
                # Request: GET /path HTTP/1.1
                metadata["type"] = "request"
                parts = first_line.split(' ')
                if len(parts) >= 1:
                    metadata["method"] = parts[0]
                if len(parts) >= 2:
                    metadata["path"] = parts[1]
                if len(parts) >= 3:
                    metadata["http_version"] = parts[2]
                    
            # Parse headers
            for line in lines[1:]:
                if b':' not in line:
                    continue
                    
                header_name, header_value = line.split(b':', 1)
                header_name = header_name.decode('utf-8', errors='ignore').strip().lower()
                header_value = header_value.decode('utf-8', errors='ignore').strip()
                
                if header_name == 'host':
                    metadata["host"] = header_value
                elif header_name == 'user-agent':
                    metadata["user_agent"] = header_value
                elif header_name == 'content-type':
                    metadata["content_type"] = header_value
                elif header_name == 'content-length':
                    metadata["content_length"] = header_value
                elif header_name == 'server':
                    metadata["server"] = header_value
                elif header_name == 'authorization':
                    metadata["has_auth_header"] = True
                    # Only extract auth type, not credentials
                    if ' ' in header_value:
                        metadata["auth_type"] = header_value.split()[0]
                    else:
                        metadata["auth_type"] = "unknown"
                        
            # Set default for auth header if not found
            if "has_auth_header" not in metadata:
                metadata["has_auth_header"] = False
                
        except Exception:
            # Malformed HTTP, skip
            pass
    
    def _decode_bytes(self, value) -> str:
        """Safely decode bytes to string."""
        if isinstance(value, bytes):
            return value.decode('utf-8', errors='ignore')
        return str(value)
