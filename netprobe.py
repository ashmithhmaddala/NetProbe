#!/usr/bin/env python3
"""
NetProbe - Network Telemetry Analyzer
=====================================

A cross-platform network telemetry analyzer for security research.
Designed for Kali Linux and security-focused distributions.

Usage:
    netprobe [options]
    netprobe -i eth0 -d 60
    netprobe -r capture.pcap
    netprobe --list-interfaces

Author: Ashmith Maddala (github.com/ashmithhmaddala)
License: MIT
"""

import argparse
import sys
import os
import signal
import time
import json
from datetime import datetime
from typing import Dict, Any, Optional

# Add parent directory to path for imports
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.capture import PacketCapture, PcapWriter, get_default_filter
from core.logger import TelemetryLogger, LogConfig, ConsoleOnlyLogger
from parsers.base import ParserRegistry
from parsers.dns import DNSParser
from parsers.http import HTTPParser
from parsers.tls import TLSParser
from detections.base import DetectionEngine
from detections.dns_tunneling import DNSTunnelingRule, DNSHighFrequencyRule
from detections.cleartext_auth import CleartextAuthRule
from detections.beaconing import BeaconingRule

# Import output utilities
try:
    from netprobe.output import (
        print_banner, print_status, print_detection, 
        print_table, print_stats, Colors, colorize, COLOR_ENABLED
    )
    HAS_OUTPUT_MODULE = True
except ImportError:
    HAS_OUTPUT_MODULE = False
    def print_banner(*args, **kwargs): pass
    def print_status(msg, status="info"): print(f"[{status}] {msg}")
    def print_detection(sev, rule, src, dst, details=None): 
        print(f"[{sev}] {rule}: {src} -> {dst}")
    def colorize(text, color): return text


__version__ = "1.0.0"


class NetProbe:
    """
    Main NetProbe analyzer class.
    
    Provides a complete network telemetry analysis pipeline with:
    - Live packet capture or PCAP file analysis
    - Protocol parsing (DNS, HTTP, TLS)
    - Threat detection rules
    - Multiple output formats
    """
    
    def __init__(
        self,
        interface: str = None,
        bpf_filter: str = None,
        output_dir: str = None,
        output_format: str = "json",
        pcap_output: str = None,
        quiet: bool = False,
        verbose: int = 0,
    ):
        """
        Initialize NetProbe.
        
        Args:
            interface: Network interface for capture
            bpf_filter: BPF filter expression
            output_dir: Directory for log files
            output_format: Output format (json, csv, text)
            pcap_output: Path to save PCAP file
            quiet: Suppress non-essential output
            verbose: Verbosity level (0-2)
        """
        self.interface = interface
        self.bpf_filter = bpf_filter or get_default_filter()
        self.output_dir = output_dir
        self.output_format = output_format
        self.pcap_output = pcap_output
        self.quiet = quiet
        self.verbose = verbose
        
        # Statistics
        self.stats = {
            "packets_total": 0,
            "packets_parsed": 0,
            "detections": 0,
            "start_time": None,
            "end_time": None,
        }
        self.detection_counts = {}
        
        # Initialize components
        self._setup_logger()
        self._setup_parsers()
        self._setup_detection_engine()
        self._setup_capture()
        
        # PCAP writer (optional)
        self.pcap_writer = None
        if pcap_output:
            self.pcap_writer = PcapWriter(pcap_output)
            
    def _setup_logger(self) -> None:
        """Initialize the logging system."""
        if self.output_dir:
            config = LogConfig(
                output_dir=self.output_dir,
                console_output=not self.quiet,
            )
            self.logger = TelemetryLogger(config)
        else:
            self.logger = ConsoleOnlyLogger()
            
    def _setup_parsers(self) -> None:
        """Register protocol parsers."""
        self.parser_registry = ParserRegistry()
        self.parser_registry.register(DNSParser())
        self.parser_registry.register(HTTPParser())
        self.parser_registry.register(TLSParser())
        
        if self.verbose >= 1 and not self.quiet:
            print_status(
                f"Loaded {len(self.parser_registry.registered_protocols)} parsers: "
                f"{', '.join(self.parser_registry.registered_protocols)}",
                "info"
            )
            
    def _setup_detection_engine(self) -> None:
        """Register detection rules."""
        self.detection_engine = DetectionEngine()
        self.detection_engine.register_rule(DNSTunnelingRule())
        self.detection_engine.register_rule(DNSHighFrequencyRule())
        self.detection_engine.register_rule(CleartextAuthRule())
        self.detection_engine.register_rule(BeaconingRule())
        
        # Set callback
        self.detection_engine.set_findings_callback(self._handle_detection)
        
        if self.verbose >= 1 and not self.quiet:
            print_status(
                f"Loaded {len(self.detection_engine.registered_rules)} detection rules: "
                f"{', '.join(self.detection_engine.registered_rules)}",
                "info"
            )
            
    def _setup_capture(self) -> None:
        """Initialize packet capture."""
        self.capture = PacketCapture(
            interface=self.interface,
            bpf_filter=self.bpf_filter,
            packet_callback=self._process_packet,
        )
        
    def _handle_detection(self, finding) -> None:
        """Handle detection findings."""
        self.stats["detections"] += 1
        
        # Track by rule
        rule_id = finding.rule_id
        self.detection_counts[rule_id] = self.detection_counts.get(rule_id, 0) + 1
        
        # Log to file
        self.logger.log_detection(finding)
        
        # Console output (if not quiet and not already output by logger)
        if not self.quiet and HAS_OUTPUT_MODULE:
            print_detection(
                severity=finding.severity.value,
                rule_name=finding.rule_name,
                src_ip=finding.source_ip or "?",
                dst_ip=finding.destination_ip or "?",
                details=finding.metadata.get("query_name") if self.verbose >= 1 else None
            )
            
    def _process_packet(self, packet) -> None:
        """Process a single packet."""
        self.stats["packets_total"] += 1
        
        # Save to PCAP if enabled
        if self.pcap_writer:
            self.pcap_writer.write_packet(packet)
            
        # Parse with all registered parsers
        parsed = self.parser_registry.parse_packet(packet)
        
        if parsed:
            self.stats["packets_parsed"] += 1
            
            # Run detection rules
            self.detection_engine.analyze(parsed)
            
            # Verbose logging
            if self.verbose >= 2:
                for proto, data in parsed.items():
                    self.logger.log_protocol_event(
                        protocol=proto,
                        metadata=data,
                        source_ip=data.get("src_ip"),
                        destination_ip=data.get("dst_ip"),
                    )
                    
    def run_live(self, duration: int = None) -> None:
        """
        Run live packet capture.
        
        Args:
            duration: Capture duration in seconds (None = until interrupted)
        """
        self.stats["start_time"] = datetime.now()
        
        if not self.quiet:
            print_status(f"Starting capture on {self.interface or 'default interface'}", "info")
            print_status(f"Filter: {self.bpf_filter}", "info")
            if duration:
                print_status(f"Duration: {duration} seconds", "info")
            print_status("Press Ctrl+C to stop\n", "info")
            
        try:
            self.capture.capture_sync(duration=duration or 0)
        except KeyboardInterrupt:
            pass
        finally:
            self._finish()
            
    def run_pcap(self, pcap_file: str) -> None:
        """
        Analyze a PCAP file.
        
        Args:
            pcap_file: Path to PCAP file
        """
        self.stats["start_time"] = datetime.now()
        
        if not self.quiet:
            print_status(f"Analyzing PCAP file: {pcap_file}", "info")
            
        try:
            self.capture.read_pcap(pcap_file)
        except FileNotFoundError:
            print_status(f"File not found: {pcap_file}", "error")
            sys.exit(1)
        except Exception as e:
            print_status(f"Error reading PCAP: {e}", "error")
            sys.exit(1)
        finally:
            self._finish()
            
    def _finish(self) -> None:
        """Clean up and print summary."""
        self.stats["end_time"] = datetime.now()
        
        # Flush PCAP writer
        if self.pcap_writer:
            self.pcap_writer.close()
            
        # Close logger
        self.logger.close()
        
        # Print summary
        if not self.quiet:
            self._print_summary()
            
    def _print_summary(self) -> None:
        """Print analysis summary."""
        duration = (self.stats["end_time"] - self.stats["start_time"]).total_seconds()
        
        summary = {
            "Duration": f"{duration:.1f}s",
            "Packets Captured": self.stats["packets_total"],
            "Packets Parsed": self.stats["packets_parsed"],
            "Total Detections": self.stats["detections"],
        }
        
        # Add per-rule counts
        for rule_id, count in self.detection_counts.items():
            summary[f"  {rule_id}"] = count
            
        if self.output_dir:
            summary["Log File"] = self.logger.current_log_file or "N/A"
            
        if HAS_OUTPUT_MODULE:
            print_stats(summary)
        else:
            print("\n=== Summary ===")
            for k, v in summary.items():
                print(f"{k}: {v}")


def list_interfaces(verbose: bool = False) -> None:
    """List available network interfaces."""
    interfaces = PacketCapture.list_interfaces()
    
    if HAS_OUTPUT_MODULE:
        print_banner(__version__, mini=True)
        
    print("\nAvailable Network Interfaces:")
    print("─" * 50)
    
    if verbose:
        headers = ["Interface", "Type", "State"]
        rows = [(i["name"], i.get("type", "?"), i.get("state", "?")) for i in interfaces]
        if HAS_OUTPUT_MODULE:
            print_table(headers, rows)
        else:
            for row in rows:
                print(f"  {row[0]:40} {row[1]:10} {row[2]}")
    else:
        for iface in interfaces:
            name = iface["name"] if isinstance(iface, dict) else iface
            print(f"  • {name}")
            
    print()


def main():
    """Main entry point."""
    parser = argparse.ArgumentParser(
        prog="netprobe",
        description="NetProbe - Network Telemetry Analyzer for Security Research",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  netprobe -i eth0 -d 60              Capture on eth0 for 60 seconds
  netprobe -i wlan0 -o ./logs         Capture and save logs
  netprobe -r capture.pcap            Analyze existing PCAP file
  netprobe --list-interfaces          Show available interfaces
  netprobe -i eth0 -w out.pcap        Capture and save to PCAP

Filters:
  netprobe -i eth0 -f "port 53"       DNS only
  netprobe -i eth0 -f "host 10.0.0.1" Specific host

LEGAL: Only use on networks you own or have explicit permission to analyze.
        """
    )
    
    # Interface options
    iface_group = parser.add_argument_group("Interface Options")
    iface_group.add_argument(
        "-i", "--interface",
        help="Network interface to capture on"
    )
    iface_group.add_argument(
        "-l", "--list-interfaces",
        action="store_true",
        help="List available network interfaces"
    )
    
    # Capture options
    capture_group = parser.add_argument_group("Capture Options")
    capture_group.add_argument(
        "-d", "--duration",
        type=int,
        metavar="SECS",
        help="Capture duration in seconds"
    )
    capture_group.add_argument(
        "-f", "--filter",
        metavar="BPF",
        help="BPF filter expression (default: DNS/HTTP/HTTPS)"
    )
    capture_group.add_argument(
        "-r", "--read",
        metavar="FILE",
        help="Read packets from PCAP file (offline analysis)"
    )
    capture_group.add_argument(
        "-w", "--write",
        metavar="FILE",
        help="Write captured packets to PCAP file"
    )
    
    # Output options
    output_group = parser.add_argument_group("Output Options")
    output_group.add_argument(
        "-o", "--output-dir",
        metavar="DIR",
        help="Directory for log files (enables file logging)"
    )
    output_group.add_argument(
        "--format",
        choices=["json", "csv", "text"],
        default="json",
        help="Output format (default: json)"
    )
    output_group.add_argument(
        "-q", "--quiet",
        action="store_true",
        help="Suppress non-essential output"
    )
    output_group.add_argument(
        "-v", "--verbose",
        action="count",
        default=0,
        help="Increase verbosity (-v, -vv)"
    )
    
    # Other options
    parser.add_argument(
        "-V", "--version",
        action="version",
        version=f"NetProbe v{__version__}"
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable colored output"
    )
    
    args = parser.parse_args()
    
    # Handle --no-color
    if args.no_color:
        os.environ['NO_COLOR'] = '1'
        
    # Handle --list-interfaces
    if args.list_interfaces:
        list_interfaces(verbose=args.verbose > 0)
        return 0
        
    # Show banner
    if not args.quiet and HAS_OUTPUT_MODULE:
        print_banner(__version__)
        
    # Check for PCAP read mode vs live capture
    if args.read:
        # Offline PCAP analysis
        probe = NetProbe(
            bpf_filter=args.filter,
            output_dir=args.output_dir,
            output_format=args.format,
            quiet=args.quiet,
            verbose=args.verbose,
        )
        probe.run_pcap(args.read)
    else:
        # Live capture
        probe = NetProbe(
            interface=args.interface,
            bpf_filter=args.filter,
            output_dir=args.output_dir,
            output_format=args.format,
            pcap_output=args.write,
            quiet=args.quiet,
            verbose=args.verbose,
        )
        
        # Handle SIGINT gracefully
        def signal_handler(sig, frame):
            if not args.quiet:
                print_status("\nShutting down...", "warning")
            probe.capture.stop()
            
        signal.signal(signal.SIGINT, signal_handler)
        
        probe.run_live(duration=args.duration)
        
    return 0


if __name__ == "__main__":
    sys.exit(main())
