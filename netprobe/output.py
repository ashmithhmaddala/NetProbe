#!/usr/bin/env python3
"""
Terminal Output Utilities
=========================

Provides colored output and formatting for terminal display.
Kali Linux style with color-coded severity levels.
"""

import sys
import os
from typing import Optional
from datetime import datetime


# ANSI Color codes
class Colors:
    """ANSI escape codes for terminal colors."""
    # Basic colors
    RED = '\033[91m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    BLUE = '\033[94m'
    MAGENTA = '\033[95m'
    CYAN = '\033[96m'
    WHITE = '\033[97m'
    GRAY = '\033[90m'
    
    # Styles
    BOLD = '\033[1m'
    DIM = '\033[2m'
    UNDERLINE = '\033[4m'
    
    # Reset
    RESET = '\033[0m'
    
    # Severity colors
    CRITICAL = '\033[91m\033[1m'  # Bold Red
    HIGH = '\033[91m'              # Red
    MEDIUM = '\033[93m'            # Yellow
    LOW = '\033[94m'               # Blue
    INFO = '\033[96m'              # Cyan


# Check if colors should be enabled
def supports_color() -> bool:
    """Check if the terminal supports colors."""
    # Disable colors if NO_COLOR env var is set (standard)
    if os.environ.get('NO_COLOR'):
        return False
    
    # Disable if not a TTY
    if not hasattr(sys.stdout, 'isatty') or not sys.stdout.isatty():
        return False
    
    # Windows needs special handling
    if sys.platform == 'win32':
        try:
            import ctypes
            kernel32 = ctypes.windll.kernel32
            # Enable ANSI escape sequences on Windows 10+
            kernel32.SetConsoleMode(kernel32.GetStdHandle(-11), 7)
            return True
        except:
            return False
    
    return True


# Global color enable flag
COLOR_ENABLED = supports_color()


def colorize(text: str, color: str) -> str:
    """Apply color to text if colors are enabled."""
    if COLOR_ENABLED:
        return f"{color}{text}{Colors.RESET}"
    return text


def severity_color(severity: str) -> str:
    """Get color code for severity level."""
    severity_map = {
        'critical': Colors.CRITICAL,
        'high': Colors.HIGH,
        'medium': Colors.MEDIUM,
        'low': Colors.LOW,
        'info': Colors.INFO,
    }
    return severity_map.get(severity.lower(), Colors.WHITE)


BANNER = r"""
 _   _      _   ____            _          
| \ | | ___| |_|  _ \ _ __ ___ | |__   ___ 
|  \| |/ _ \ __| |_) | '__/ _ \| '_ \ / _ \
| |\  |  __/ |_|  __/| | | (_) | |_) |  __/
|_| \_|\___|\__|_|   |_|  \___/|_.__/ \___|
                                           
  Network Telemetry Analyzer v{version}
  github.com/ashmithhmaddala
"""

BANNER_MINI = """
------------------------------------------------------------
  NetProbe v{version} - Network Telemetry Analyzer
  For authorized security research only
------------------------------------------------------------
"""


def print_banner(version: str = "1.0.0", mini: bool = False) -> None:
    """Print the tool banner."""
    banner = BANNER_MINI if mini else BANNER
    print(colorize(banner.format(version=version), Colors.CYAN))


def print_status(message: str, status: str = "info") -> None:
    """Print a status message with icon."""
    icons = {
        'info': ('*', Colors.BLUE),
        'success': ('✓', Colors.GREEN),
        'warning': ('!', Colors.YELLOW),
        'error': ('✗', Colors.RED),
        'debug': ('?', Colors.GRAY),
    }
    icon, color = icons.get(status, ('*', Colors.WHITE))
    timestamp = datetime.now().strftime('%H:%M:%S')
    print(f"{colorize(f'[{timestamp}]', Colors.GRAY)} {colorize(f'[{icon}]', color)} {message}")


def print_detection(
    severity: str,
    rule_name: str,
    src_ip: str,
    dst_ip: str,
    details: Optional[str] = None
) -> None:
    """Print a detection alert with severity coloring."""
    timestamp = datetime.now().strftime('%H:%M:%S')
    sev_color = severity_color(severity)
    
    sev_label = colorize(f'[{severity.upper():^8}]', sev_color)
    time_label = colorize(f'[{timestamp}]', Colors.GRAY)
    
    output = f"{time_label} {sev_label} {colorize(rule_name, Colors.BOLD)}: {src_ip} → {dst_ip}"
    print(output)
    
    if details:
        print(f"           └─ {colorize(details, Colors.DIM)}")


def print_table(headers: list, rows: list, title: Optional[str] = None) -> None:
    """Print a formatted table."""
    if title:
        print(f"\n{colorize(title, Colors.BOLD)}")
        print("─" * 60)
    
    # Calculate column widths
    widths = [len(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], len(str(cell)))
    
    # Print header
    header_line = " │ ".join(colorize(h.ljust(widths[i]), Colors.BOLD) for i, h in enumerate(headers))
    print(f" {header_line}")
    print("─" * (sum(widths) + 3 * (len(headers) - 1) + 2))
    
    # Print rows
    for row in rows:
        row_line = " │ ".join(str(cell).ljust(widths[i]) for i, cell in enumerate(row))
        print(f" {row_line}")


def print_stats(stats: dict) -> None:
    """Print statistics summary."""
    print(f"\n{colorize('-' * 50, Colors.CYAN)}")
    print(colorize(" Analysis Summary", Colors.BOLD))
    print(colorize('-' * 50, Colors.CYAN))
    
    for key, value in stats.items():
        label = key.replace('_', ' ').title()
        print(f"  {colorize(label + ':', Colors.DIM):30} {colorize(str(value), Colors.WHITE)}")
    
    print(colorize('-' * 50, Colors.CYAN))


def print_progress(current: int, total: int, prefix: str = "Progress") -> None:
    """Print a progress bar."""
    bar_length = 40
    filled = int(bar_length * current / total) if total > 0 else 0
    bar = '█' * filled + '░' * (bar_length - filled)
    percent = (current / total * 100) if total > 0 else 0
    
    sys.stdout.write(f'\r{prefix}: {colorize(bar, Colors.CYAN)} {percent:5.1f}% ({current}/{total})')
    sys.stdout.flush()
    
    if current >= total:
        print()  # Newline when complete
