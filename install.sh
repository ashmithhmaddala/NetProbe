#!/bin/bash
#
# NetProbe Installation Script for Linux/Kali
# Run with: sudo bash install.sh
#

set -e

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m' # No Color

# Banner
echo -e "${CYAN}"
echo "------------------------------------------------------------"
echo "  NetProbe Installer"
echo "  Network Telemetry Analyzer"
echo "  github.com/ashmithhmaddala"
echo "------------------------------------------------------------"
echo -e "${NC}"

# Check if running as root
if [ "$EUID" -ne 0 ]; then
    echo -e "${RED}[!] Please run as root (sudo bash install.sh)${NC}"
    exit 1
fi

echo -e "${GREEN}[*] Checking system requirements...${NC}"

# Detect distro
if [ -f /etc/os-release ]; then
    . /etc/os-release
    DISTRO=$ID
else
    DISTRO="unknown"
fi

echo -e "${CYAN}[*] Detected OS: ${DISTRO}${NC}"

# Install system dependencies
echo -e "${GREEN}[*] Installing system dependencies...${NC}"

case $DISTRO in
    kali|debian|ubuntu|parrot)
        apt-get update
        apt-get install -y python3 python3-pip python3-venv libpcap-dev tcpdump
        ;;
    fedora|centos|rhel)
        dnf install -y python3 python3-pip libpcap-devel tcpdump
        ;;
    arch|manjaro)
        pacman -S --noconfirm python python-pip libpcap tcpdump
        ;;
    *)
        echo -e "${YELLOW}[!] Unknown distro, attempting generic install...${NC}"
        ;;
esac

# Check Python version
PYTHON_VERSION=$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')
echo -e "${CYAN}[*] Python version: ${PYTHON_VERSION}${NC}"

# Install Python dependencies
echo -e "${GREEN}[*] Installing Python dependencies...${NC}"
pip3 install --upgrade pip
pip3 install scapy

# Install netprobe
echo -e "${GREEN}[*] Installing NetProbe...${NC}"

# Get script directory
SCRIPT_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"

# Install using pip (editable mode for development)
pip3 install -e "$SCRIPT_DIR"

# Create symlink in /usr/local/bin
if [ -f "$SCRIPT_DIR/netprobe.py" ]; then
    chmod +x "$SCRIPT_DIR/netprobe.py"
    ln -sf "$SCRIPT_DIR/netprobe.py" /usr/local/bin/netprobe
    echo -e "${GREEN}[+] Created symlink: /usr/local/bin/netprobe${NC}"
fi

# Set capabilities (alternative to running as root)
echo -e "${GREEN}[*] Setting network capabilities...${NC}"
PYTHON_PATH=$(which python3)
if [ -n "$PYTHON_PATH" ]; then
    setcap cap_net_raw,cap_net_admin=eip "$PYTHON_PATH" 2>/dev/null || true
    echo -e "${YELLOW}[!] Note: You may still need to run as root for packet capture${NC}"
fi

# Verify installation
echo -e "${GREEN}[*] Verifying installation...${NC}"
if command -v netprobe &> /dev/null; then
    echo -e "${GREEN}[+] NetProbe installed successfully!${NC}"
    echo ""
    netprobe --version
else
    echo -e "${YELLOW}[!] Installed but 'netprobe' command not in PATH${NC}"
    echo -e "${YELLOW}    You can run it directly: python3 $SCRIPT_DIR/netprobe.py${NC}"
fi

echo ""
echo -e "${CYAN}------------------------------------------------------------${NC}"
echo -e "${GREEN}Installation complete.${NC}"
echo ""
echo -e "Usage:"
echo -e "  ${CYAN}sudo netprobe -i eth0 -d 60${NC}     Capture for 60 seconds"
echo -e "  ${CYAN}sudo netprobe -l${NC}                 List interfaces"
echo -e "  ${CYAN}sudo netprobe -r file.pcap${NC}       Analyze PCAP file"
echo -e "  ${CYAN}netprobe --help${NC}                  Show all options"
echo ""
echo -e "${YELLOW}Note: Packet capture requires root privileges.${NC}"
echo -e "${CYAN}------------------------------------------------------------${NC}"
