# OmniWatch Installation & Quick Start Guide

## Prerequisites Checklist

- ✅ Kali Linux system (or Linux with development tools)
- ✅ Python 3.8 or higher
- ✅ Root/sudo access
- ✅ Network interface connected to target network
- ✅ ~100MB disk space

## Step 1: System Preparation

### Update System
```bash
sudo apt-get update
sudo apt-get upgrade -y
```

### Install System Dependencies
```bash
sudo apt-get install -y \
    python3 \
    python3-pip \
    python3-dev \
    build-essential \
    git \
    macchanger \
    arp-scan \
    nmap \
    tcpdump \
    libpcap-dev
```

## Step 2: OmniWatch Installation

### Clone OmniWatch
```bash
cd /opt/
sudo git clone https://github.com/your-repo/omniwatch.git
cd omniwatch
```

### Install Python Dependencies
```bash
sudo pip3 install --upgrade pip setuptools wheel

# Install OmniWatch requirements
sudo pip3 install -r requirements.txt

# Or with specific versions
sudo pip3 install \
    scapy==2.5.0 \
    opencv-python==4.8.1.78 \
    fpdf==1.7.2 \
    rich==13.6.0 \
    pandas==2.0.3 \
    requests==2.31.0
```

### Set Permissions
```bash
chmod +x main.py
chmod +x -R /opt/omniwatch/
```

## Step 3: Configuration

### Identify Your Network Interface

```bash
# List available interfaces
ip link show

# Or use iwconfig for wireless
iwconfig
```

**Example output:**
```
1: lo: <LOOPBACK,UP>
2: eth0: <BROADCAST,MULTICAST,UP>
3: wlan0: <BROADCAST,MULTICAST,UP>
```

### Identify Your Network Range

```bash
# Get current IP and netmask
ip addr show

# Get gateway
ip route show default

# Scan for devices
sudo arp-scan -l
```

**Example output:**
```
Interface: eth0, datalink type: EN10MB (Ethernet)
Starting arp-scan 1.9.8 with 256 hosts (http://www.nmap.org/arp-scan/)
192.168.0.1     00:11:22:33:44:55   Netis (Gateway)
192.168.0.100   AA:BB:CC:DD:EE:FF   EZVIZ (Camera)
```

### Edit config.py (Optional)

```bash
# Edit network range if needed (default: 192.168.0.0/24)
sudo nano config.py

# Change these if your network is different:
NETWORK_RANGE = "192.168.0.0/24"      # Your network
GATEWAY_SUFFIX = ".254"               # Gateway IP suffix
```

## Step 4: Verification

### Verify Installation
```bash
# Test Python import
python3 -c "import scapy; import cv2; import rich; print('✓ All dependencies installed')"

# Check main.py syntax
python3 -m py_compile main.py
echo "✓ main.py syntax valid"

# List OmniWatch modules
ls -la /opt/omniwatch/*.py
```

### Verify Root Access
```bash
# This should run without password prompt (if sudo is configured)
sudo id
```

## Step 5: First Run

### Basic Startup
```bash
cd /opt/omniwatch
sudo python3 main.py
```

**Expected output:**
```
╭─────────────────────────────────────────╮
│  OmniWatch - Professional Network...    │
│  Automated MitM Framework for Kali...   │
│  Use responsibly and ethically          │
╰─────────────────────────────────────────╯

[cyan]Initializing OmniWatch components...[/]
[yellow]→ Starting network discovery...[/]
[green]✓ Gateway found: 192.168.0.254 (00:11:22:33:44:55)[/]
[green]✓ Camera found: 192.168.0.100 (AA:BB:CC:DD:EE:FF)[/]
[green]✓ Network interface: eth0[/]
[green]All components initialized successfully![/]
```

### Launch Dashboard
The Rich dashboard will appear showing:
- Live targets discovered
- MitM status (IDLE/ACTIVE)
- Recent activity log
- Network statistics

## Step 6: Operating OmniWatch

### Dashboard Interface

**Layout:**
```
┌──────────────────────────────────────────┐
│ OmniWatch - Network Surveillance [14:30] │
├──────────────────────────┬───────────────┤
│ Discovered Targets       │ Recent Activity│
│ IP | MAC | Type | Status │ Time | Event  │
├──────────────────────────┼───────────────┤
│ MitM Status              │ Statistics    │
│ 🟢 IDLE                  │ Packets: 1234 │
└──────────────────────────┴───────────────┘
Commands: [start] [stop] [report] [exit]
```

### Start Attack

**Option 1: Via Dashboard**
- Type: `start`
- Press Enter
- Watch status change to 🔴 ACTIVE

**Option 2: Command Line**
```bash
sudo python3 main.py --auto-start
```

### Monitor Traffic

The dashboard will show:
- Real-time DNS queries
- HTTP requests
- Connected devices
- Captured statistics

### Generate Report

**Via Dashboard:**
- Type: `report`
- Press Enter
- PDF saved to `reports/omniwatch_report_[TIMESTAMP].pdf`

**Via Command Line:**
```bash
# After attack, generate report manually
python3 -c "
from reporter import PDFReportGenerator
from analyzer import TrafficDatabase

db = TrafficDatabase()
reporter = PDFReportGenerator()

devices = db.get_devices()
dns = db.get_dns_queries()
http = db.get_http_traffic()
domains = db.get_top_domains()

reporter.generate_daily_report(
    devices, dns, http, domains,
    {'total_devices': len(devices)}
)
"
```

### Stop Attack

**Via Dashboard:**
- Type: `stop`
- Network will be automatically restored
- ARP tables will be re-arped

**Via Command Line:**
```bash
# Press Ctrl+C during dashboard
# Graceful shutdown will:
# - Stop ARP poisoning
# - Stop traffic analysis
# - Restore ARP tables
# - Clean up system settings
```

## Step 7: Data Access

### View Captured Data

**Database Location:**
```bash
ls -la /opt/omniwatch/omniwatch.db
```

**Query Database:**
```bash
sqlite3 /opt/omniwatch/omniwatch.db

# List tables
.tables

# View recent DNS queries
SELECT * FROM dns_queries ORDER BY timestamp DESC LIMIT 10;

# View HTTP traffic
SELECT * FROM http_traffic ORDER BY timestamp DESC LIMIT 10;

# View devices
SELECT * FROM network_devices;
```

**View Logs:**
```bash
tail -f /opt/omniwatch/omniwatch.log
```

**View Reports:**
```bash
ls -la /opt/omniwatch/reports/
```

**View Captured Frames:**
```bash
ls -la /opt/omniwatch/captures/
```

## Advanced Usage

### Custom Network Scan

```bash
# Scan specific network
sudo python3 main.py

# Edit config.py during runtime:
# NETWORK_RANGE = "10.0.0.0/24"
```

### Specify Target Manually

```python
# Edit main.py or create custom script
from discovery import TargetDiscovery
from mitm_engine import MitMEngine

gateway_ip = "192.168.0.254"
target_ip = "192.168.0.100"
interface = "eth0"

mitm = MitMEngine(gateway_ip, target_ip, interface)
mitm.prepare_attack()
mitm.start_poisoning()
```

### Run as Background Service

```bash
# Create systemd service
sudo nano /etc/systemd/system/omniwatch.service
```

**Service file content:**
```ini
[Unit]
Description=OmniWatch Network Surveillance
After=network-online.target

[Service]
Type=simple
User=root
WorkingDirectory=/opt/omniwatch
ExecStart=/usr/bin/python3 /opt/omniwatch/main.py --auto-start
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
```

**Enable service:**
```bash
sudo systemctl daemon-reload
sudo systemctl enable omniwatch
sudo systemctl start omniwatch
sudo systemctl status omniwatch
```

## Troubleshooting

### Issue: "Permission denied" or root errors

**Solution:**
```bash
# Run with sudo
sudo python3 main.py

# Or set SUID bit (advanced)
sudo chmod +s /usr/bin/python3
```

### Issue: "Could not identify gateway or camera"

**Solution:**
```bash
# Check network connectivity
ping 192.168.0.254

# Manually scan
sudo arp-scan -l

# Check if targets are on network
nmap -sn 192.168.0.0/24
```

### Issue: ModuleNotFoundError (scapy, cv2, etc.)

**Solution:**
```bash
# Reinstall dependencies with force
sudo pip3 install --force-reinstall -r requirements.txt

# Or individually
sudo pip3 install scapy
sudo pip3 install opencv-python
```

### Issue: Network connectivity lost after running

**Solution:**
```bash
# Restore network manually
sudo arp -d 192.168.0.254
sudo arp -d 192.168.0.100

# Or reboot system
sudo reboot
```

### Issue: Database locked errors

**Solution:**
```bash
# Stop any running instances
sudo pkill -f "python3 main.py"

# Remove lock file
rm -f /opt/omniwatch/omniwatch.db-wal
rm -f /opt/omniwatch/omniwatch.db-shm

# Restart
sudo python3 main.py
```

## Performance Tuning

### Increase Scan Frequency

Edit `config.py`:
```python
SCAN_INTERVAL = 60  # Scan every minute instead of 5
```

### Reduce ARP Packet Rate

```python
ARP_PACKET_INTERVAL = 5  # Send every 5 seconds (less network spam)
```

### Database Cleanup

```bash
# Manual cleanup
python3 -c "
from analyzer import TrafficDatabase
db = TrafficDatabase()
db.cleanup_old_records(retention_days=7)
"
```

## Security Best Practices

1. **Always use sudo** - Do not run as regular user
2. **Monitor logs** - Check omniwatch.log for errors
3. **Clean shutdown** - Always stop gracefully (Ctrl+C)
4. **Test first** - Run in safe environment first
5. **Legal compliance** - Only use on authorized networks
6. **Regular backups** - Backup omniwatch.db before cleanup

## Next Steps

- Read [README.md](README.md) for detailed documentation
- Review [config.py](config.py) for all available options
- Check individual module files for advanced features
- Explore database queries for custom reporting

---

**Need Help?**
- Check logs: `tail -f /opt/omniwatch/omniwatch.log`
- Test components individually
- Verify network connectivity
- Run with verbose logging enabled

**OmniWatch v1.0.0** - Ready for deployment
