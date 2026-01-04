"""
Base Protocol Parser
====================

Abstract base class for all protocol parsers in the telemetry analyzer.

Design Philosophy:
------------------
1. METADATA ONLY: Parsers extract protocol headers and metadata, never payload content
2. STRUCTURED OUTPUT: All parsers return dictionaries for consistent JSON serialization
3. FAIL-SAFE: Parsing errors should return None, not raise exceptions
4. EXTENSIBLE: Easy to add new protocol parsers by inheriting from BaseParser

Each parser is responsible for:
- Detecting if a packet belongs to its protocol
- Extracting relevant metadata fields
- Normalizing data for downstream detection rules
"""

from abc import ABC, abstractmethod
from typing import Optional, Dict, Any
from scapy.packet import Packet


class BaseParser(ABC):
    """
    Abstract base class for protocol parsers.
    
    All protocol parsers must implement:
    - can_parse(): Check if packet is relevant
    - parse(): Extract metadata from packet
    """
    
    @property
    @abstractmethod
    def protocol_name(self) -> str:
        """Return the name of the protocol this parser handles."""
        pass
    
    @abstractmethod
    def can_parse(self, packet: Packet) -> bool:
        """
        Check if this parser can handle the given packet.
        
        Args:
            packet: Scapy packet to check
            
        Returns:
            True if this parser should process the packet
        """
        pass
    
    @abstractmethod
    def parse(self, packet: Packet) -> Optional[Dict[str, Any]]:
        """
        Extract metadata from the packet.
        
        IMPORTANT: This method should NEVER extract payload data.
        Focus only on protocol headers and metadata.
        
        Args:
            packet: Scapy packet to parse
            
        Returns:
            Dictionary of extracted metadata, or None if parsing failed
        """
        pass
    
    def safe_parse(self, packet: Packet) -> Optional[Dict[str, Any]]:
        """
        Wrapper that catches exceptions during parsing.
        
        Args:
            packet: Scapy packet to parse
            
        Returns:
            Parsed metadata or None on error
        """
        try:
            if not self.can_parse(packet):
                return None
            return self.parse(packet)
        except Exception as e:
            # Silently handle malformed packets
            return None


class ParserRegistry:
    """
    Registry for managing multiple protocol parsers.
    
    This allows the telemetry analyzer to dynamically process
    packets through all registered parsers.
    """
    
    def __init__(self):
        self._parsers: Dict[str, BaseParser] = {}
        
    def register(self, parser: BaseParser) -> None:
        """
        Register a parser for use in packet processing.
        
        Args:
            parser: Parser instance to register
        """
        self._parsers[parser.protocol_name] = parser
        
    def unregister(self, protocol_name: str) -> None:
        """
        Remove a parser from the registry.
        
        Args:
            protocol_name: Name of the protocol to unregister
        """
        if protocol_name in self._parsers:
            del self._parsers[protocol_name]
            
    def parse_packet(self, packet: Packet) -> Dict[str, Dict[str, Any]]:
        """
        Run packet through all registered parsers.
        
        Args:
            packet: Scapy packet to process
            
        Returns:
            Dictionary mapping protocol names to their parsed metadata
        """
        results = {}
        for name, parser in self._parsers.items():
            metadata = parser.safe_parse(packet)
            if metadata:
                results[name] = metadata
        return results
    
    @property
    def registered_protocols(self) -> list:
        """List all registered protocol names."""
        return list(self._parsers.keys())
