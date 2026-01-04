"""
Packet Capture Engine
=====================

This module provides a Scapy-based packet capture interface designed for
lab-scoped network telemetry analysis.

ETHICAL USAGE NOTICE:
- Only capture traffic on networks you own or have explicit permission to analyze
- This tool captures metadata only, not payload contents
- Designed for security research and educational purposes

The capture engine is designed to be:
1. Non-intrusive: Passive sniffing only
2. Metadata-focused: Extracts headers, not payloads
3. Configurable: Interface and filter selection

CROSS-PLATFORM SUPPORT:
- Linux: Uses libpcap (install: apt install libpcap-dev)
- Windows: Uses Npcap (install from npcap.com)
- macOS: Uses built-in libpcap
"""

from scapy.all import sniff, conf, rdpcap, wrpcap
from typing import Callable, Optional, List
import threading
import time
import platform
import os


class PacketCapture:
    """
    A configurable packet capture engine using Scapy.
    
    This class provides a clean interface for capturing network packets
    with support for:
    - Interface selection
    - BPF filter configuration
    - Callback-based packet processing
    - Graceful start/stop controls
    
    Security Note:
    --------------
    Requires administrator/root privileges to capture packets.
    Only use on networks you own or have explicit permission to monitor.
    """
    
    def __init__(
        self,
        interface: Optional[str] = None,
        bpf_filter: Optional[str] = None,
        packet_callback: Optional[Callable] = None
    ):
        """
        Initialize the packet capture engine.
        
        Args:
            interface: Network interface to capture on (None = default)
            bpf_filter: Berkeley Packet Filter string for traffic filtering
            packet_callback: Function to call for each captured packet
        """
        self.interface = interface
        self.bpf_filter = bpf_filter
        self.packet_callback = packet_callback
        self._running = False
        self._capture_thread = None
        self._packet_count = 0
        
    def set_callback(self, callback: Callable) -> None:
        """
        Set or update the packet processing callback.
        
        The callback receives a single Scapy packet object and should
        return quickly to avoid dropping packets.
        
        Args:
            callback: Function(packet) -> None
        """
        self.packet_callback = callback
        
    def set_filter(self, bpf_filter: str) -> None:
        """
        Set the BPF filter for packet capture.
        
        Common filters for this analyzer:
        - "port 53": DNS traffic only
        - "port 80 or port 443": HTTP/HTTPS traffic
        - "tcp or udp": All TCP and UDP traffic
        
        Args:
            bpf_filter: BPF filter string
        """
        self.bpf_filter = bpf_filter
        
    def _process_packet(self, packet) -> None:
        """
        Internal packet handler that tracks statistics and forwards to callback.
        
        Args:
            packet: Scapy packet object
        """
        self._packet_count += 1
        
        if self.packet_callback:
            try:
                self.packet_callback(packet)
            except Exception as e:
                # Log but don't crash on callback errors
                print(f"[!] Packet callback error: {e}")
                
    def start(self, duration: Optional[int] = None, packet_count: Optional[int] = None) -> None:
        """
        Start packet capture in a background thread.
        
        Args:
            duration: Stop after N seconds (None = run until stop())
            packet_count: Stop after N packets (None = unlimited)
        """
        if self._running:
            print("[!] Capture already running")
            return
            
        self._running = True
        self._packet_count = 0
        
        def capture_thread():
            try:
                print(f"[*] Starting capture on interface: {self.interface or 'default'}")
                if self.bpf_filter:
                    print(f"[*] BPF Filter: {self.bpf_filter}")
                    
                sniff(
                    iface=self.interface,
                    filter=self.bpf_filter,
                    prn=self._process_packet,
                    store=False,  # Don't store packets in memory
                    timeout=duration,
                    count=packet_count or 0,
                    stop_filter=lambda _: not self._running
                )
            except PermissionError:
                print("[!] Permission denied. Run with administrator/root privileges.")
            except Exception as e:
                print(f"[!] Capture error: {e}")
            finally:
                self._running = False
                print(f"[*] Capture stopped. Total packets: {self._packet_count}")
                
        self._capture_thread = threading.Thread(target=capture_thread, daemon=True)
        self._capture_thread.start()
        
    def stop(self) -> None:
        """Stop the packet capture gracefully."""
        self._running = False
        if self._capture_thread:
            self._capture_thread.join(timeout=2)
            
    def capture_sync(self, duration: int = 60, packet_count: Optional[int] = None) -> None:
        """
        Capture packets synchronously (blocking).
        
        Args:
            duration: Capture duration in seconds
            packet_count: Maximum packets to capture
        """
        self._running = True
        self._packet_count = 0
        
        try:
            print(f"[*] Starting synchronous capture for {duration}s")
            print(f"[*] Interface: {self.interface or 'default'}")
            if self.bpf_filter:
                print(f"[*] BPF Filter: {self.bpf_filter}")
                
            sniff(
                iface=self.interface,
                filter=self.bpf_filter,
                prn=self._process_packet,
                store=False,
                timeout=duration,
                count=packet_count or 0
            )
        except PermissionError:
            print("[!] Permission denied. Run with administrator/root privileges.")
        except Exception as e:
            print(f"[!] Capture error: {e}")
        finally:
            self._running = False
            print(f"[*] Capture complete. Total packets: {self._packet_count}")
            
    @property
    def is_running(self) -> bool:
        """Check if capture is currently running."""
        return self._running
        
    @property
    def packets_captured(self) -> int:
        """Get the number of packets captured in current session."""
        return self._packet_count
        
    @staticmethod
    def list_interfaces() -> List[dict]:
        """
        List available network interfaces with details.
        
        Returns:
            List of interface information dictionaries
        """
        from scapy.arch import get_if_list
        
        interfaces = []
        raw_list = get_if_list()
        
        for iface in raw_list:
            info = {"name": iface, "description": ""}
            
            # Try to get more details on Linux
            if platform.system() == "Linux":
                try:
                    # Check if interface is up
                    with open(f"/sys/class/net/{iface}/operstate", "r") as f:
                        info["state"] = f.read().strip()
                except:
                    info["state"] = "unknown"
                    
                # Get interface type
                if iface.startswith("eth") or iface.startswith("en"):
                    info["type"] = "ethernet"
                elif iface.startswith("wlan") or iface.startswith("wl"):
                    info["type"] = "wireless"
                elif iface == "lo":
                    info["type"] = "loopback"
                else:
                    info["type"] = "other"
            else:
                info["state"] = "unknown"
                info["type"] = "unknown"
                    
            interfaces.append(info)
            
        return interfaces
    
    @staticmethod
    def get_friendly_interfaces() -> List[str]:
        """
        Get list of interface names only (simple list).
        
        Returns:
            List of interface name strings
        """
        from scapy.arch import get_if_list
        return get_if_list()
    
    def read_pcap(self, pcap_file: str) -> None:
        """
        Read packets from a PCAP file instead of live capture.
        
        Useful for:
        - Analyzing saved captures
        - Offline forensics
        - Testing detection rules
        
        Args:
            pcap_file: Path to PCAP file
        """
        if not os.path.exists(pcap_file):
            raise FileNotFoundError(f"PCAP file not found: {pcap_file}")
            
        self._running = True
        self._packet_count = 0
        
        try:
            packets = rdpcap(pcap_file)
            for packet in packets:
                if not self._running:
                    break
                self._process_packet(packet)
        except Exception as e:
            print(f"[!] Error reading PCAP: {e}")
        finally:
            self._running = False


class PcapWriter:
    """
    Write captured packets to PCAP file for later analysis.
    
    Useful for:
    - Saving interesting traffic
    - Creating test datasets
    - Evidence preservation
    """
    
    def __init__(self, output_file: str):
        """
        Initialize PCAP writer.
        
        Args:
            output_file: Path to output PCAP file
        """
        self.output_file = output_file
        self._packets = []
        self._lock = threading.Lock()
        
    def write_packet(self, packet) -> None:
        """Add a packet to the write buffer."""
        with self._lock:
            self._packets.append(packet)
            
    def flush(self) -> int:
        """
        Write buffered packets to file.
        
        Returns:
            Number of packets written
        """
        with self._lock:
            if self._packets:
                wrpcap(self.output_file, self._packets, append=True)
                count = len(self._packets)
                self._packets = []
                return count
        return 0
    
    def close(self) -> None:
        """Flush remaining packets and close."""
        self.flush()


def get_default_filter() -> str:
    """
    Get a default BPF filter suitable for this analyzer.
    
    This filter captures:
    - DNS (port 53): For DNS tunneling detection
    - HTTP (port 80): For cleartext authentication detection
    - HTTPS (port 443): For TLS handshake analysis
    
    Returns:
        BPF filter string
    """
    return "port 53 or port 80 or port 443"
