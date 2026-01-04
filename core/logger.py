"""
JSON Logger for SIEM Integration
================================

Provides structured JSON logging suitable for Security Information and
Event Management (SIEM) systems like Splunk, Elasticsearch, or Azure Sentinel.

OUTPUT FORMAT:
--------------
Logs are written as JSON Lines (one JSON object per line) for easy ingestion
by log aggregation systems.

Each log entry includes:
- Timestamp in ISO 8601 format
- Event type (detection, protocol_event, system_event)
- Source/destination information
- Structured metadata

LOG ROTATION:
-------------
The logger supports:
- Maximum file size limits
- Automatic rotation with numbered backups
- Timestamp-based file naming
"""

import json
import os
import time
from datetime import datetime, timezone
from typing import Any, Dict, Optional, List
from pathlib import Path
import threading
from dataclasses import dataclass

# Import detection types if available
try:
    from detections.base import DetectionFinding
except ImportError:
    DetectionFinding = None


@dataclass
class LogConfig:
    """Configuration for the JSON logger."""
    output_dir: str = "./logs"
    file_prefix: str = "telemetry"
    max_file_size_mb: int = 100
    max_backup_files: int = 10
    pretty_print: bool = False
    console_output: bool = True


class TelemetryLogger:
    """
    JSON logger for network telemetry events.
    
    Produces SIEM-compatible JSON logs with:
    - Consistent timestamp formatting
    - Structured event data
    - Automatic file rotation
    """
    
    def __init__(self, config: Optional[LogConfig] = None):
        """
        Initialize the telemetry logger.
        
        Args:
            config: Logger configuration (uses defaults if None)
        """
        self.config = config or LogConfig()
        self._ensure_output_dir()
        self._current_file = None
        self._file_handle = None
        self._lock = threading.Lock()
        self._event_count = 0
        
    def _ensure_output_dir(self) -> None:
        """Create output directory if it doesn't exist."""
        Path(self.config.output_dir).mkdir(parents=True, exist_ok=True)
        
    def _get_current_filename(self) -> str:
        """Generate filename for current log file."""
        date_str = datetime.now().strftime("%Y%m%d")
        return os.path.join(
            self.config.output_dir,
            f"{self.config.file_prefix}_{date_str}.jsonl"
        )
        
    def _open_file(self) -> None:
        """Open or rotate the log file."""
        filename = self._get_current_filename()
        
        # Check if we need to rotate
        if self._file_handle and self._current_file != filename:
            self._file_handle.close()
            self._file_handle = None
            
        # Check file size for rotation
        if self._file_handle and os.path.exists(filename):
            size_mb = os.path.getsize(filename) / (1024 * 1024)
            if size_mb >= self.config.max_file_size_mb:
                self._rotate_file(filename)
                self._file_handle.close()
                self._file_handle = None
                
        # Open file if needed
        if not self._file_handle:
            self._current_file = filename
            self._file_handle = open(filename, "a", encoding="utf-8")
            
    def _rotate_file(self, filename: str) -> None:
        """Rotate log file with numbered backups."""
        for i in range(self.config.max_backup_files - 1, 0, -1):
            old_name = f"{filename}.{i}"
            new_name = f"{filename}.{i + 1}"
            if os.path.exists(old_name):
                if i + 1 >= self.config.max_backup_files:
                    os.remove(old_name)
                else:
                    os.rename(old_name, new_name)
                    
        if os.path.exists(filename):
            os.rename(filename, f"{filename}.1")
            
    def _format_timestamp(self, ts: Optional[float] = None) -> str:
        """Format timestamp as ISO 8601 with timezone."""
        dt = datetime.fromtimestamp(ts or time.time(), tz=timezone.utc)
        return dt.isoformat()
    
    def _write_entry(self, entry: Dict[str, Any]) -> None:
        """Write a log entry to file and optionally console."""
        with self._lock:
            self._open_file()
            
            # Add standard fields
            if "timestamp" not in entry:
                entry["timestamp"] = self._format_timestamp()
            elif isinstance(entry["timestamp"], (int, float)):
                entry["timestamp"] = self._format_timestamp(entry["timestamp"])
                
            # Write to file
            if self.config.pretty_print:
                json_str = json.dumps(entry, indent=2, default=str)
            else:
                json_str = json.dumps(entry, default=str)
                
            self._file_handle.write(json_str + "\n")
            self._file_handle.flush()
            self._event_count += 1
            
            # Console output
            if self.config.console_output:
                self._console_print(entry)
                
    def _console_print(self, entry: Dict[str, Any]) -> None:
        """Print a formatted summary to console."""
        event_type = entry.get("event_type", "unknown")
        timestamp = entry.get("timestamp", "")[:19]  # Truncate to readable length
        
        if event_type == "detection":
            severity = entry.get("severity", "unknown").upper()
            rule = entry.get("rule_name", "unknown")
            src = entry.get("source_ip", "?")
            dst = entry.get("destination_ip", "?")
            print(f"[{timestamp}] [{severity}] {rule}: {src} -> {dst}")
        elif event_type == "protocol_event":
            protocol = entry.get("protocol", "unknown")
            src = entry.get("source_ip", "?")
            dst = entry.get("destination_ip", "?")
            print(f"[{timestamp}] [PROTO] {protocol}: {src} -> {dst}")
        else:
            msg = entry.get("message", str(entry))
            print(f"[{timestamp}] [{event_type.upper()}] {msg}")
    
    def log_detection(self, finding) -> None:
        """
        Log a detection finding.
        
        Args:
            finding: DetectionFinding object or dict
        """
        if hasattr(finding, "to_dict"):
            entry = finding.to_dict()
        else:
            entry = dict(finding)
            
        entry["event_type"] = "detection"
        self._write_entry(entry)
        
    def log_protocol_event(
        self,
        protocol: str,
        metadata: Dict[str, Any],
        source_ip: Optional[str] = None,
        destination_ip: Optional[str] = None
    ) -> None:
        """
        Log a protocol parsing event.
        
        Use this to log protocol metadata even when no detection fires.
        Useful for baseline analysis and forensics.
        
        Args:
            protocol: Protocol name (dns, http, tls)
            metadata: Parsed protocol metadata
            source_ip: Source IP address
            destination_ip: Destination IP address
        """
        entry = {
            "event_type": "protocol_event",
            "protocol": protocol,
            "source_ip": source_ip,
            "destination_ip": destination_ip,
            "metadata": metadata,
        }
        self._write_entry(entry)
        
    def log_system_event(
        self,
        message: str,
        level: str = "info",
        details: Optional[Dict[str, Any]] = None
    ) -> None:
        """
        Log a system event (startup, shutdown, errors).
        
        Args:
            message: Event message
            level: Log level (info, warning, error)
            details: Additional details
        """
        entry = {
            "event_type": "system_event",
            "level": level,
            "message": message,
            "details": details or {},
        }
        self._write_entry(entry)
        
    def log_raw(self, entry: Dict[str, Any]) -> None:
        """
        Log a raw dictionary entry.
        
        Args:
            entry: Dictionary to log
        """
        self._write_entry(entry)
        
    def close(self) -> None:
        """Close the logger and flush any pending writes."""
        with self._lock:
            if self._file_handle:
                self._file_handle.close()
                self._file_handle = None
                
    @property
    def event_count(self) -> int:
        """Get total number of events logged."""
        return self._event_count
    
    @property
    def current_log_file(self) -> Optional[str]:
        """Get the current log file path."""
        return self._current_file


class ConsoleOnlyLogger(TelemetryLogger):
    """
    A logger variant that only outputs to console (no file writes).
    
    Useful for quick testing and debugging.
    """
    
    def __init__(self):
        config = LogConfig(console_output=True)
        super().__init__(config)
        
    def _write_entry(self, entry: Dict[str, Any]) -> None:
        """Override to skip file writing."""
        with self._lock:
            if "timestamp" not in entry:
                entry["timestamp"] = self._format_timestamp()
            elif isinstance(entry["timestamp"], (int, float)):
                entry["timestamp"] = self._format_timestamp(entry["timestamp"])
                
            self._event_count += 1
            self._console_print(entry)
