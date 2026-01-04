#!/usr/bin/env python3
"""
NetProbe - Network Telemetry Analyzer
=====================================

A cross-platform network telemetry analyzer for security research.
Designed for Kali Linux and other security-focused distributions.

Author: Ashmith Maddala (github.com/ashmithhmaddala)
License: MIT
"""

import sys
import os
import platform

# Version info
__version__ = "1.0.0"
__author__ = "Ashmith Maddala"
__license__ = "MIT"

# Platform detection
IS_LINUX = platform.system() == "Linux"
IS_WINDOWS = platform.system() == "Windows"
IS_MACOS = platform.system() == "Darwin"
IS_ROOT = os.geteuid() == 0 if hasattr(os, 'geteuid') else True


def check_dependencies():
    """Check if required dependencies are available."""
    errors = []
    
    try:
        import scapy
    except ImportError:
        errors.append("scapy not installed. Install with: pip install scapy")
    
    # Check for libpcap on Linux
    if IS_LINUX:
        import shutil
        if not shutil.which("tcpdump"):
            # tcpdump presence usually indicates libpcap
            errors.append("libpcap may not be installed. Install with: apt install libpcap-dev")
    
    return errors


def check_permissions():
    """Check if we have necessary permissions for packet capture."""
    if IS_LINUX and not IS_ROOT:
        return False, "Root privileges required. Run with: sudo netprobe"
    if IS_WINDOWS:
        try:
            import ctypes
            if not ctypes.windll.shell32.IsUserAnAdmin():
                return False, "Administrator privileges required. Run as Administrator."
        except:
            pass
    return True, None
