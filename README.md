# OmniWatch - Professional Network Surveillance Framework

## Overview

OmniWatch is a modular, production-ready Man-in-the-Middle (MitM) framework designed for Kali Linux. It provides automated network surveillance with dynamic target discovery, ARP poisoning, stream interception, and comprehensive traffic analysis.

**⚠️ Disclaimer:** This tool is intended for authorized penetration testing and security research only. Unauthorized access to network systems is illegal. Use responsibly and ethically.

## Features

- ✅ **Dynamic Target Discovery**: Automatic identification of gateway and camera via MAC vendor IDs
- ✅ **DHCP IP Tracking**: Re-scans every 5 minutes to detect IP changes
- ✅ **ARP Poisoning**: Asynchronous ARP spoofing between router and target
- ✅ **MAC Spoofing**: Automatic MAC address spoofing via macchanger
- ✅ **Stream Interception**: Capture RTSP (554) and HTTP/SDK (8000/8443) traffic
- ✅ **Video Frame Capture**: Extract frames from intercepted streams using OpenCV
- ✅ **DNS/HTTP Logging**: Capture all DNS queries and HTTP headers
- ✅ **SQLite Database**: Persistent storage of network metadata
- ✅ **PDF Reports**: Automated daily surveillance reports
- ✅ **Rich Dashboard**: Real-time CLI dashboard with live statistics
- ✅ **Graceful Shutdown**: Automatic ARP restoration and cleanup

## Architecture

```
OmniWatch/
├── main.py                 # Main entry point & CLI dashboard
├── config.py              # Centralized configuration
├── utils.py               # Utility functions (MAC spoof, IP forward, etc.)
├── discovery.py           # Dynamic target discovery engine
├── mitm_engine.py         # ARP poisoning & traffic forwarding
├── video_processor.py     # Stream interception & frame capture
├── analyzer.py            # Traffic analysis & SQLite database
├── reporter.py            # PDF report generation
└── requirements.txt       # Python dependencies
```

## Installation

### Prerequisites

- Kali Linux (or Linux with necessary tools)
- Python 3.8+
- Root privileges (sudo)
- Network interface with monitor mode support (for advanced features)

### Setup

1. **Clone/Download OmniWatch:**
```bash
cd /opt/
git clone https://github.com/your-repo/omniwatch.git
cd omniwatch
```

2. **Install System Dependencies:**
```bash
sudo apt-get update
sudo apt-get install -y python3-pip macchanger tcpdump arp-scan nmap
```

3. **Install Python Dependencies:**
```bash
sudo pip3 install -r requirements.txt
```

4. **Make main.py executable:**
```bash
chmod +x main.py
```

## Usage

### Basic Usage

**Start OmniWatch with auto-discovery:**
```bash
sudo python3 main.py
```

**Start with automatic attack:**
```bash
sudo python3 main.py --auto-start
```

### Dashboard Commands

Once the dashboard is running, you can:

- **Start Attack**: Begins ARP poisoning between gateway and target
- **Stop Attack**: Gracefully stops spoofing and restores ARP tables
- **Generate Report**: Creates a PDF report of surveillance data
- **Exit**: Cleanly shutdown with network restoration

### Configuration

Edit `config.py` to customize:

```python
# Network scanning
NETWORK_RANGE = "192.168.0.0/24"      # Target network
SCAN_INTERVAL = 300                   # Re-scan every 5 minutes

# MitM Settings
ARP_PACKET_INTERVAL = 2              # ARP packet frequency
MAC_SPOOF_ENABLED = True             # Enable MAC spoofing

# Capture Settings
FRAME_CAPTURE_INTERVAL = 1           # Capture frames every 1 sec
RTSP_PORT = 554                      # RTSP stream port
HTTP_SDK_PORT = 8000                 # HTTP/SDK port

# Database
DB_PATH = Path(__file__).parent / "omniwatch.db"
LOG_RETENTION_DAYS = 30

# Reporting
REPORT_DIR = Path(__file__).parent / "reports"
```

## Module Documentation

### Module 1: Dynamic Target Discovery (discovery.py)

**Purpose**: Automatically identify and track network targets

**Key Functions**:
- `TargetDiscovery.scan_network()` - Scan 192.168.0.0/24 range
- `TargetDiscovery.probe_open_ports()` - Probe target ports
- `TargetDiscovery.get_gateway()` - Get identified gateway
- `TargetDiscovery.get_camera()` - Get identified camera

**Features**:
- Gateway identification via .254 suffix
- EZVIZ camera detection by MAC vendor ID
- Port probing for service identification
- DHCP change detection

### Module 2: Advanced MitM Engine (mitm_engine.py)

**Purpose**: Execute ARP poisoning and maintain MitM position

**Key Functions**:
- `MitMEngine.prepare_attack()` - Enable IP forwarding, change MAC
- `MitMEngine.start_poisoning()` - Begin ARP spoofing
- `MitMEngine.stop_poisoning()` - Stop attack and restore network
- `MitMEngine.is_active()` - Check attack status

**Features**:
- Bidirectional ARP poisoning
- Automatic re-arping on exit
- IP forwarding management
- MAC address spoofing integration

### Module 3: Stream Interception (video_processor.py)

**Purpose**: Intercept and extract video streams

**Key Classes**:
- `StreamSniffer` - Capture RTSP/HTTP packets
- `FrameCapture` - Extract video frames via OpenCV
- `VideoInjectionEngine` - Replace frames with injected content

**Features**:
- Real-time packet sniffing
- Frame extraction and storage
- Video injection placeholders
- Statistics tracking

### Module 4: Traffic Analysis (analyzer.py)

**Purpose**: Log and analyze network traffic

**Key Classes**:
- `TrafficDatabase` - SQLite persistence layer
- `TrafficAnalyzer` - Real-time packet analysis

**Features**:
- DNS query logging
- HTTP header extraction
- Device tracking
- Top domain statistics
- Automatic cleanup of old records

### Module 5: Reporting (reporter.py)

**Purpose**: Generate PDF surveillance reports

**Key Functions**:
- `PDFReportGenerator.generate_daily_report()` - Full report
- `PDFReportGenerator.generate_summary_report()` - Quick summary

**Report Contents**:
- Executive summary
- Active devices list
- Top visited domains
- Recent DNS activity
- HTTP traffic logs

### Module 6: CLI Dashboard (main.py)

**Purpose**: Real-time interactive dashboard using Rich

**Features**:
- Live target discovery display
- MitM status indicator
- Real-time activity log
- Network statistics
- Command interface (start/stop/report)

## Attack Workflow

```
1. Start OmniWatch
   ↓
2. Discover Gateway & Camera (192.168.0.254 & EZVIZ)
   ↓
3. Enable IP Forwarding
   ↓
4. Change MAC Address
   ↓
5. Resolve Target MACs
   ↓
6. Start ARP Poisoning
   ↓
7. Begin Traffic Analysis & Logging
   ↓
8. Intercept Video Streams
   ↓
9. Monitor Dashboard
   ↓
10. Generate Reports
   ↓
11. Graceful Shutdown (Re-arp & Restore)
```

## Database Schema

### DNS Queries Table
```sql
- id (PRIMARY KEY)
- timestamp
- source_ip
- destination_domain
- query_type
- response_ip
- created_at
```

### HTTP Traffic Table
```sql
- id (PRIMARY KEY)
- timestamp
- source_ip
- destination_ip
- destination_port
- host_header
- method
- path
- user_agent
- created_at
```

### Network Devices Table
```sql
- id (PRIMARY KEY)
- ip_address (UNIQUE)
- mac_address
- device_type
- first_seen
- last_seen
- total_packets
- created_at
```

## Security Considerations

1. **Root Privileges**: OmniWatch requires root to manipulate network stack
2. **Legal Compliance**: Only use on authorized networks
3. **Network Impact**: ARP poisoning can disrupt network connectivity
4. **Logging**: All activities are logged for accountability
5. **Cleanup**: Always stop the attack gracefully to restore network

## Troubleshooting

### "Failed to enable IP forwarding"
```bash
# Check if running as root
sudo su -
```

### "Could not identify gateway or camera"
```bash
# Manually specify targets
sudo python3 main.py --target-ip 192.168.0.100
```

### "Permission denied" errors
```bash
# Ensure running with sudo
sudo python3 main.py
```

### Missing dependencies
```bash
# Reinstall requirements
sudo pip3 install --upgrade -r requirements.txt
```

## Advanced Usage

### Custom Network Range
Edit `config.py`:
```python
NETWORK_RANGE = "10.0.0.0/24"  # Your network
```

### Manual Mode (Python API)
```python
from discovery import TargetDiscovery
from mitm_engine import MitMEngine

discovery = TargetDiscovery()
discovery.scan_network()

gateway = discovery.get_gateway()
camera = discovery.get_camera()

mitm = MitMEngine(gateway.ip, camera.ip, "eth0")
mitm.prepare_attack()
mitm.start_poisoning()
```

## Performance Notes

- **Scan Interval**: 5 minutes (configurable in config.py)
- **ARP Packet Rate**: 2 seconds (prevent network spam)
- **Database Query**: Optimized with indices on timestamp/IP
- **Memory Usage**: ~50MB base + data storage

## Reporting & Output

**Generated Files**:
- `omniwatch.db` - SQLite database
- `omniwatch.log` - Application logs
- `reports/` - PDF reports
- `captures/` - Video frames

**Report Format**:
```
omniwatch_report_YYYYMMDD_HHMMSS.pdf
- Executive Summary
- Network Devices
- Top Visited Domains
- DNS Activity
- HTTP Traffic
```

## Contributing

To extend OmniWatch:

1. Add new modules following the existing pattern
2. Implement proper logging via `logging` module
3. Add configuration options to `config.py`
4. Update this README with new features

## License

This project is provided for educational and authorized security testing purposes only.

## References

- [Scapy Documentation](https://scapy.readthedocs.io/)
- [OpenCV Documentation](https://docs.opencv.org/)
- [Rich Library](https://rich.readthedocs.io/)
- [FPDF Library](http://www.fpdf.org/)

## Support

For issues and questions:
1. Check the troubleshooting section
2. Review config.py for proper settings
3. Check logs in omniwatch.log
4. Ensure all dependencies are installed

---

**OmniWatch v1.0.0** - Professional Network Surveillance Framework for Kali Linux
#   o m n i w a t c h  
 