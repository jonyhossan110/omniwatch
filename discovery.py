"""
OmniWatch Dynamic Target Discovery Module
Scans network for router and camera targets with dynamic IP tracking
"""

import logging
import threading
import time
from typing import Dict, Optional, List, Tuple
from dataclasses import dataclass, asdict
from datetime import datetime

from scapy.all import ARP, Ether, srp, get_if_hwaddr
from scapy.arch import getmacbyip

import config
import utils

logger = logging.getLogger(__name__)


@dataclass
class NetworkTarget:
    """Represents a discovered network target"""
    ip: str
    mac: str
    hostname: Optional[str] = None
    device_type: str = "Unknown"
    ports_open: List[int] = None
    last_seen: str = ""
    
    def __post_init__(self):
        if self.ports_open is None:
            self.ports_open = []
        if not self.last_seen:
            self.last_seen = datetime.now().isoformat()


class TargetDiscovery:
    """
    Dynamic target discovery engine for network scanning
    Automatically identifies gateway and target devices
    """
    
    def __init__(self, network_range: str = config.NETWORK_RANGE):
        self.network_range = network_range
        self.gateway: Optional[NetworkTarget] = None
        self.targets: Dict[str, NetworkTarget] = {}
        self.ezviz_camera: Optional[NetworkTarget] = None
        self.scanning = False
        self.scan_thread = None
        self.last_scan_time = None
        
    def start_discovery(self):
        """Start the discovery engine with periodic scanning"""
        self.scanning = True
        self.scan_thread = threading.Thread(target=self._scan_loop, daemon=True)
        self.scan_thread.start()
        logger.info("Target discovery started")
        
    def stop_discovery(self):
        """Stop the discovery engine"""
        self.scanning = False
        if self.scan_thread:
            self.scan_thread.join(timeout=5)
        logger.info("Target discovery stopped")
        
    def _scan_loop(self):
        """Periodic scanning loop"""
        while self.scanning:
            self.scan_network()
            time.sleep(config.SCAN_INTERVAL)
            
    def scan_network(self) -> Dict[str, NetworkTarget]:
        """
        Scan the network range for active devices
        
        Returns:
            Dictionary of discovered targets
        """
        try:
            logger.info(f"Scanning network range: {self.network_range}")
            
            # Create ARP request
            arp_request = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=self.network_range)
            
            # Send ARP request and receive responses
            answered, unanswered = srp(arp_request, timeout=2, verbose=False)
            
            current_targets = {}
            
            for sent, received in answered:
                ip = received.psrc
                mac = received.hwsrc
                
                target = NetworkTarget(
                    ip=ip,
                    mac=mac,
                    device_type=self._classify_device(ip, mac),
                    last_seen=datetime.now().isoformat()
                )
                
                current_targets[ip] = target
                
                # Identify gateway (ends with .254)
                if ip.endswith(config.GATEWAY_SUFFIX):
                    self.gateway = target
                    target.device_type = "Gateway"
                    logger.info(f"Gateway identified: {ip} ({mac})")
                
                # Identify EZVIZ camera
                if utils.is_ezviz_device(mac) or ip.endswith(".100"):  # Common EZVIZ IP
                    target.device_type = "EZVIZ Camera"
                    self.ezviz_camera = target
                    logger.info(f"EZVIZ Camera identified: {ip} ({mac})")
            
            # Update targets (handle IP changes via DHCP)
            self._handle_dhcp_changes(current_targets)
            
            self.targets = current_targets
            self.last_scan_time = datetime.now().isoformat()
            
            logger.debug(f"Scan complete: Found {len(current_targets)} devices")
            return current_targets
            
        except Exception as e:
            logger.error(f"Network scan failed: {e}")
            return {}
    
    def _classify_device(self, ip: str, mac: str) -> str:
        """
        Classify device type based on MAC and IP patterns
        
        Args:
            ip: IP address
            mac: MAC address
            
        Returns:
            Device type string
        """
        if utils.is_ezviz_device(mac):
            return "EZVIZ Camera"
        
        if ip.endswith(config.GATEWAY_SUFFIX):
            return "Gateway"
        
        # Check for Netis router patterns
        mac_prefix = mac[:8].upper()
        if mac_prefix in ["00:19:15", "00:1D:AA"]:  # Netis MAC prefixes
            return "Netis Router"
        
        return "Unknown Device"
    
    def _handle_dhcp_changes(self, current_targets: Dict[str, NetworkTarget]):
        """
        Handle dynamic IP address changes from DHCP
        
        Args:
            current_targets: Currently discovered targets
        """
        # Check if EZVIZ camera changed IP
        if self.ezviz_camera:
            camera_found = False
            for ip, target in current_targets.items():
                if target.device_type == "EZVIZ Camera":
                    if ip != self.ezviz_camera.ip:
                        logger.warning(
                            f"EZVIZ Camera IP changed: {self.ezviz_camera.ip} -> {ip}"
                        )
                    camera_found = True
                    break
            
            if not camera_found:
                logger.warning("EZVIZ Camera is no longer responding")
    
    def probe_open_ports(self, target_ip: str, ports: List[int] = None) -> List[int]:
        """
        Probe target for open ports using TCP SYN
        
        Args:
            target_ip: Target IP address
            ports: List of ports to probe (uses config defaults if None)
            
        Returns:
            List of open ports
        """
        if ports is None:
            ports = config.TARGET_PORTS
        
        open_ports = []
        
        try:
            for port in ports:
                # Simple TCP probe using Scapy
                from scapy.all import IP, TCP, sr1
                
                packet = IP(dst=target_ip) / TCP(dport=port, flags="S")
                response = sr1(packet, timeout=1, verbose=False)
                
                if response and response.haslayer(TCP):
                    tcp_layer = response[TCP]
                    if tcp_layer.flags & 0x12:  # SYN-ACK
                        open_ports.append(port)
                        logger.debug(f"Port {port} open on {target_ip}")
                        
        except Exception as e:
            logger.debug(f"Port probing failed for {target_ip}: {e}")
        
        # Update target's open ports
        if target_ip in self.targets:
            self.targets[target_ip].ports_open = open_ports
        
        return open_ports
    
    def get_gateway(self) -> Optional[NetworkTarget]:
        """Get identified gateway target"""
        return self.gateway
    
    def get_camera(self) -> Optional[NetworkTarget]:
        """Get identified EZVIZ camera target"""
        return self.ezviz_camera
    
    def get_all_targets(self) -> Dict[str, NetworkTarget]:
        """Get all discovered targets"""
        return self.targets
    
    def get_target_status(self) -> Dict:
        """Get current discovery status"""
        return {
            "gateway": asdict(self.gateway) if self.gateway else None,
            "camera": asdict(self.ezviz_camera) if self.ezviz_camera else None,
            "total_devices": len(self.targets),
            "last_scan": self.last_scan_time,
            "all_targets": [asdict(t) for t in self.targets.values()]
        }
