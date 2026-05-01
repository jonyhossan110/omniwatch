"""
OmniWatch Utility Module
Helper functions and common utilities
"""

import logging
import subprocess
import sys
from typing import Optional
from pathlib import Path
import config

# Configure logging
logging.basicConfig(
    level=config.LOG_LEVEL,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler(config.LOG_FILE),
        logging.StreamHandler()
    ]
)

logger = logging.getLogger(__name__)


def check_root_privileges() -> bool:
    """Check if the script is running with root privileges"""
    if sys.platform != "linux":
        logger.warning("Warning: This tool is designed for Kali Linux. Current OS may not be Linux.")
        return False
    
    if os.geteuid() != 0:
        logger.error("ERROR: This tool requires root privileges. Run with: sudo python3 main.py")
        return False
    
    logger.info("Root privileges verified")
    return True


def run_command(command: str, check: bool = True) -> tuple[bool, str]:
    """
    Execute a system command safely
    
    Args:
        command: Command to execute
        check: Whether to check return code
        
    Returns:
        Tuple of (success, output)
    """
    try:
        result = subprocess.run(
            command,
            shell=True,
            capture_output=True,
            text=True,
            check=False
        )
        
        if check and result.returncode != 0:
            logger.error(f"Command failed: {command}\nError: {result.stderr}")
            return False, result.stderr
        
        logger.debug(f"Command executed: {command}")
        return True, result.stdout
    except Exception as e:
        logger.error(f"Exception running command: {e}")
        return False, str(e)


def change_mac_address(interface: str, new_mac: Optional[str] = None) -> bool:
    """
    Change the MAC address of a network interface
    
    Args:
        interface: Network interface name (e.g., 'eth0')
        new_mac: New MAC address (if None, generates random)
        
    Returns:
        True if successful
    """
    try:
        # Bring interface down
        success, _ = run_command(f"ip link set {interface} down")
        if not success:
            return False
        
        # Change MAC address
        if new_mac:
            cmd = f"macchanger -m {new_mac} {interface}"
        else:
            cmd = f"macchanger -r {interface}"
        
        success, _ = run_command(cmd)
        if not success:
            return False
        
        # Bring interface back up
        success, _ = run_command(f"ip link set {interface} up")
        if success:
            logger.info(f"MAC address changed on {interface}")
        return success
        
    except Exception as e:
        logger.error(f"Failed to change MAC address: {e}")
        return False


def enable_ip_forwarding() -> bool:
    """
    Enable IP forwarding on the system
    
    Returns:
        True if successful
    """
    try:
        success, _ = run_command("echo 1 > /proc/sys/net/ipv4/ip_forward")
        if success:
            logger.info("IP forwarding enabled")
        return success
    except Exception as e:
        logger.error(f"Failed to enable IP forwarding: {e}")
        return False


def disable_ip_forwarding() -> bool:
    """
    Disable IP forwarding on the system
    
    Returns:
        True if successful
    """
    try:
        success, _ = run_command("echo 0 > /proc/sys/net/ipv4/ip_forward")
        if success:
            logger.info("IP forwarding disabled")
        return success
    except Exception as e:
        logger.error(f"Failed to disable IP forwarding: {e}")
        return False


def get_network_interface() -> Optional[str]:
    """
    Get the default network interface
    
    Returns:
        Interface name or None if not found
    """
    try:
        success, output = run_command("ip route | grep default | awk '{print $5}'")
        if success and output.strip():
            interface = output.strip().split('\n')[0]
            logger.info(f"Default interface detected: {interface}")
            return interface
        return None
    except Exception as e:
        logger.error(f"Failed to get network interface: {e}")
        return None


def parse_ipv4_address(ip_str: str) -> bool:
    """
    Validate IPv4 address format
    
    Args:
        ip_str: IP address string
        
    Returns:
        True if valid
    """
    try:
        parts = ip_str.split('.')
        if len(parts) != 4:
            return False
        for part in parts:
            if not 0 <= int(part) <= 255:
                return False
        return True
    except:
        return False


def mac_to_int(mac: str) -> int:
    """Convert MAC address string to integer"""
    return int(mac.replace(':', ''), 16)


def int_to_mac(mac_int: int) -> str:
    """Convert integer to MAC address string"""
    mac_hex = format(mac_int, '012x')
    return ':'.join(mac_hex[i:i+2] for i in range(0, 12, 2))


def is_ezviz_device(mac: str) -> bool:
    """
    Check if MAC address belongs to EZVIZ device
    
    Args:
        mac: MAC address string
        
    Returns:
        True if EZVIZ device
    """
    mac_prefix = mac.upper()[:8]
    return any(mac_prefix.startswith(vendor.upper()) for vendor in config.EZVIZ_MAC_VENDORS)


def cleanup():
    """Cleanup function for graceful shutdown"""
    logger.info("Starting cleanup...")
    
    # Restore IP forwarding
    disable_ip_forwarding()
    
    logger.info("Cleanup complete")


# Import os at module level for check_root_privileges
import os
