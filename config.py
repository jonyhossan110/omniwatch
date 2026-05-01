"""
OmniWatch Configuration Module
Centralized configuration for the MitM framework
"""

import os
from pathlib import Path

# ============ Network Configuration ============
NETWORK_RANGE = "192.168.0.0/24"
GATEWAY_SUFFIX = ".254"
GATEWAY_PORT = 8000
TARGET_PORTS = [554, 8000, 8443]  # RTSP, HTTP/SDK, HTTPS
SCAN_INTERVAL = 300  # Re-scan every 5 minutes

# ============ MitM Configuration ============
ARP_PACKET_INTERVAL = 2  # Send ARP packets every 2 seconds
MAC_SPOOF_ENABLED = True
IP_FORWARD_PATH = "/proc/sys/net/ipv4/ip_forward"

# ============ Capture Configuration ============
RTSP_PORT = 554
HTTP_SDK_PORT = 8000
HTTPS_PORT = 8443
STREAM_TIMEOUT = 30
FRAME_CAPTURE_INTERVAL = 1  # Capture frame every 1 second

# ============ Database Configuration ============
DB_PATH = Path(__file__).parent / "omniwatch.db"
LOG_RETENTION_DAYS = 30

# ============ Reporting Configuration ============
REPORT_DIR = Path(__file__).parent / "reports"
REPORT_FORMAT = "PDF"

# ============ MAC Vendor IDs ============
EZVIZ_MAC_VENDORS = [
    "DC:43:BD",  # EZVIZ commonly used MAC prefix
    "58:8A:5E",
    "A0:14:3D",
]

# ============ Output Directories ============
REPORT_DIR.mkdir(exist_ok=True)
CAPTURE_DIR = Path(__file__).parent / "captures"
CAPTURE_DIR.mkdir(exist_ok=True)

# ============ Logging Configuration ============
LOG_LEVEL = "INFO"
LOG_FILE = Path(__file__).parent / "omniwatch.log"

# ============ CLI Configuration ============
DASHBOARD_REFRESH_RATE = 1  # Refresh dashboard every 1 second
