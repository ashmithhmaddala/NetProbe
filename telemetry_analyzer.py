"""
Network Telemetry Analyzer - Main Orchestrator
==============================================

A lab-scoped network telemetry analyzer for learning and security research.

LEGAL AND ETHICAL USAGE:
------------------------
This tool is designed EXCLUSIVELY for:
✓ Analyzing traffic on your own machine
✓ Controlled lab network environments  
✓ Educational and security research purposes

DO NOT use this tool to:
✗ Capture traffic on networks you don't own or have permission to analyze
✗ Intercept private communications
✗ Decrypt or inspect payload contents
✗ Conduct any form of unauthorized surveillance

REQUIREMENTS:
-------------
- Administrator/root privileges (required for packet capture)
- Python 3.8+
- Scapy library

USAGE:
------
    python telemetry_analyzer.py --interface "Ethernet" --duration 60
    python telemetry_analyzer.py --list-interfaces
    python telemetry_analyzer.py --help
"""

import argparse
import sys
import signal
import time
from typing import Dict, Any

# Local imports
from core.capture import PacketCapture, get_default_filter
from core.logger import TelemetryLogger, LogConfig, ConsoleOnlyLogger
from parsers.base import ParserRegistry
from parsers.dns import DNSParser
from detections.base import DetectionEngine
from detections.dns_tunneling import DNSTunnelingRule, DNSHighFrequencyRule


class TelemetryAnalyzer:
    """
    Main orchestrator for the network telemetry analyzer.
    
    This class wires together:
    - Packet capture engine
    - Protocol parsers
    - Detection rules
    - JSON logging
    
    Architecture Flow:
    ------------------
    Packets → Capture → Parsers → Detection Engine → Logger
    """
    
    def __init__(
        self,
        interface: str = None,
        bpf_filter: str = None,
        output_dir: str = "./logs",
        console_only: bool = False,
        log_all_events: bool = False,
    ):
        """
        Initialize the telemetry analyzer.
        
        Args:
            interface: Network interface to capture on
            bpf_filter: BPF filter for traffic selection
            output_dir: Directory for log files
            console_only: If True, only output to console (no files)
            log_all_events: If True, log all protocol events (verbose)
        """
        self.log_all_events = log_all_events
        
        # Initialize logger
        if console_only:
            self.logger = ConsoleOnlyLogger()
        else:
            config = LogConfig(
                output_dir=output_dir,
                console_output=True,
            )
            self.logger = TelemetryLogger(config)
            
        # Initialize parser registry
        self.parser_registry = ParserRegistry()
        self._register_parsers()
        
        # Initialize detection engine
        self.detection_engine = DetectionEngine()
        self._register_detection_rules()
        
        # Set up detection callback to logger
        self.detection_engine.set_findings_callback(self.logger.log_detection)
        
        # Initialize capture engine
        self.capture = PacketCapture(
            interface=interface,
            bpf_filter=bpf_filter or get_default_filter(),
            packet_callback=self._process_packet,
        )
        
        # Statistics
        self._packets_processed = 0
        self._detections_count = 0
        
    def _register_parsers(self) -> None:
        """Register all protocol parsers."""
        # DNS parser - for DNS tunneling, beaconing detection
        self.parser_registry.register(DNSParser())
        
        # TODO: Add HTTP parser for cleartext auth detection
        # self.parser_registry.register(HTTPParser())
        
        # TODO: Add TLS parser for handshake analysis
        # self.parser_registry.register(TLSParser())
        
        self.logger.log_system_event(
            f"Registered {len(self.parser_registry.registered_protocols)} protocol parsers: "
            f"{', '.join(self.parser_registry.registered_protocols)}"
        )
        
    def _register_detection_rules(self) -> None:
        """Register all detection rules."""
        # DNS Tunneling Detection
        # Detects high entropy, long queries indicating possible data exfiltration
        self.detection_engine.register_rule(DNSTunnelingRule())
        
        # DNS High Frequency Detection
        # Detects rapid queries to same domain (beaconing indicator)
        self.detection_engine.register_rule(DNSHighFrequencyRule())
        
        # TODO: Add cleartext auth detection rule
        # self.detection_engine.register_rule(CleartextAuthRule())
        
        # TODO: Add beaconing detection rule
        # self.detection_engine.register_rule(BeaconingRule())
        
        self.logger.log_system_event(
            f"Registered {len(self.detection_engine.registered_rules)} detection rules: "
            f"{', '.join(self.detection_engine.registered_rules)}"
        )
        
    def _process_packet(self, packet) -> None:
        """
        Process a captured packet through parsers and detection rules.
        
        This is the main packet processing pipeline:
        1. Parse packet with all registered protocol parsers
        2. Run parsed data through detection rules
        3. Log any detections (and optionally all events)
        """
        self._packets_processed += 1
        
        # Step 1: Parse packet with all registered parsers
        parsed_data = self.parser_registry.parse_packet(packet)
        
        if not parsed_data:
            return  # No parser could handle this packet
            
        # Step 2: Run detection rules
        findings = self.detection_engine.analyze(parsed_data)
        self._detections_count += len(findings)
        
        # Step 3: Optionally log all protocol events (verbose mode)
        if self.log_all_events:
            for protocol, metadata in parsed_data.items():
                self.logger.log_protocol_event(
                    protocol=protocol,
                    metadata=metadata,
                    source_ip=metadata.get("src_ip"),
                    destination_ip=metadata.get("dst_ip"),
                )
                
    def start(self, duration: int = None) -> None:
        """
        Start the telemetry analyzer.
        
        Args:
            duration: Capture duration in seconds (None = run until stopped)
        """
        print("\n" + "=" * 60)
        print("Network Telemetry Analyzer - Lab/Research Use Only")
        print("=" * 60)
        print("\n⚠️  LEGAL NOTICE: Only use on networks you own or have")
        print("    explicit permission to analyze.\n")
        
        self.logger.log_system_event(
            "Telemetry analyzer starting",
            details={
                "interface": self.capture.interface,
                "filter": self.capture.bpf_filter,
                "duration": duration,
                "parsers": self.parser_registry.registered_protocols,
                "detection_rules": self.detection_engine.registered_rules,
            }
        )
        
        try:
            if duration:
                self.capture.capture_sync(duration=duration)
            else:
                self.capture.start()
                # Keep main thread alive
                while self.capture.is_running:
                    time.sleep(1)
        except KeyboardInterrupt:
            print("\n[*] Interrupted by user")
        finally:
            self.stop()
            
    def stop(self) -> None:
        """Stop the analyzer and clean up."""
        self.capture.stop()
        
        self.logger.log_system_event(
            "Telemetry analyzer stopped",
            details={
                "packets_processed": self._packets_processed,
                "detections_count": self._detections_count,
            }
        )
        
        print(f"\n[*] Analysis complete:")
        print(f"    Packets processed: {self._packets_processed}")
        print(f"    Detections: {self._detections_count}")
        if self.logger.current_log_file:
            print(f"    Log file: {self.logger.current_log_file}")
            
        self.logger.close()


def list_interfaces() -> None:
    """List available network interfaces."""
    print("\nAvailable network interfaces:")
    print("-" * 40)
    
    try:
        interfaces = PacketCapture.list_interfaces()
        for iface in interfaces:
            print(f"  • {iface}")
    except Exception as e:
        print(f"  Error listing interfaces: {e}")
        print("  (You may need administrator privileges)")
        
    print()


def main():
    """Main entry point."""
    parser = argparse.ArgumentParser(
        description="Network Telemetry Analyzer - Lab/Research Use Only",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s --interface "Ethernet" --duration 60
  %(prog)s --list-interfaces
  %(prog)s --console-only --verbose

LEGAL NOTICE: Only use on networks you own or have explicit permission to analyze.
        """
    )
    
    parser.add_argument(
        "-i", "--interface",
        help="Network interface to capture on (default: system default)"
    )
    parser.add_argument(
        "-f", "--filter",
        help="BPF filter (default: DNS, HTTP, HTTPS traffic)"
    )
    parser.add_argument(
        "-d", "--duration",
        type=int,
        help="Capture duration in seconds (default: run until Ctrl+C)"
    )
    parser.add_argument(
        "-o", "--output-dir",
        default="./logs",
        help="Output directory for log files (default: ./logs)"
    )
    parser.add_argument(
        "--console-only",
        action="store_true",
        help="Output to console only (no log files)"
    )
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Log all protocol events, not just detections"
    )
    parser.add_argument(
        "--list-interfaces",
        action="store_true",
        help="List available network interfaces and exit"
    )
    
    args = parser.parse_args()
    
    # Handle --list-interfaces
    if args.list_interfaces:
        list_interfaces()
        return
        
    # Create and run analyzer
    analyzer = TelemetryAnalyzer(
        interface=args.interface,
        bpf_filter=args.filter,
        output_dir=args.output_dir,
        console_only=args.console_only,
        log_all_events=args.verbose,
    )
    
    # Handle SIGINT gracefully
    def signal_handler(sig, frame):
        print("\n[*] Shutting down...")
        analyzer.stop()
        sys.exit(0)
        
    signal.signal(signal.SIGINT, signal_handler)
    
    # Start analysis
    analyzer.start(duration=args.duration)


if __name__ == "__main__":
    main()
