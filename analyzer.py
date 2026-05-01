"""
OmniWatch Global Traffic Analyzer & Database Module
Captures and analyzes network traffic with persistent storage
"""

import logging
import threading
import sqlite3
import time
from typing import List, Dict, Optional
from datetime import datetime, timedelta
from pathlib import Path
from collections import defaultdict

from scapy.all import sniff, IP, DNS, DNSQR, TCP

import config

logger = logging.getLogger(__name__)


class TrafficDatabase:
    """
    SQLite database for traffic analysis
    """
    
    def __init__(self, db_path: Path = config.DB_PATH):
        """
        Initialize database
        
        Args:
            db_path: Path to SQLite database file
        """
        self.db_path = db_path
        self.db_path.parent.mkdir(exist_ok=True)
        self._init_database()
    
    def _init_database(self):
        """Initialize database schema"""
        try:
            conn = sqlite3.connect(str(self.db_path))
            cursor = conn.cursor()
            
            # DNS queries table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS dns_queries (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    source_ip TEXT NOT NULL,
                    destination_domain TEXT NOT NULL,
                    query_type TEXT,
                    response_ip TEXT,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            ''')
            
            # HTTP traffic table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS http_traffic (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    source_ip TEXT NOT NULL,
                    destination_ip TEXT NOT NULL,
                    destination_port INTEGER,
                    host_header TEXT,
                    method TEXT,
                    path TEXT,
                    user_agent TEXT,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            ''')
            
            # Network devices table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS network_devices (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ip_address TEXT UNIQUE NOT NULL,
                    mac_address TEXT,
                    device_type TEXT,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    total_packets INTEGER DEFAULT 0,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            ''')
            
            # Create indices for better query performance
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_dns_timestamp ON dns_queries(timestamp)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_http_timestamp ON http_traffic(timestamp)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_http_source ON http_traffic(source_ip)')
            
            conn.commit()
            conn.close()
            
            logger.info(f"Database initialized: {self.db_path}")
            
        except Exception as e:
            logger.error(f"Database initialization failed: {e}")
    
    def log_dns_query(self, timestamp: str, source_ip: str, domain: str, query_type: str = "A"):
        """Log DNS query"""
        try:
            conn = sqlite3.connect(str(self.db_path))
            cursor = conn.cursor()
            
            cursor.execute(
                'INSERT INTO dns_queries (timestamp, source_ip, destination_domain, query_type) VALUES (?, ?, ?, ?)',
                (timestamp, source_ip, domain, query_type)
            )
            
            conn.commit()
            conn.close()
            
        except Exception as e:
            logger.debug(f"Failed to log DNS query: {e}")
    
    def log_http_traffic(self, timestamp: str, source_ip: str, dest_ip: str, dest_port: int, host: str = ""):
        """Log HTTP traffic"""
        try:
            conn = sqlite3.connect(str(self.db_path))
            cursor = conn.cursor()
            
            cursor.execute(
                'INSERT INTO http_traffic (timestamp, source_ip, destination_ip, destination_port, host_header) VALUES (?, ?, ?, ?, ?)',
                (timestamp, source_ip, dest_ip, dest_port, host)
            )
            
            conn.commit()
            conn.close()
            
        except Exception as e:
            logger.debug(f"Failed to log HTTP traffic: {e}")
    
    def log_device(self, ip: str, mac: str = "", device_type: str = ""):
        """Log network device"""
        try:
            conn = sqlite3.connect(str(self.db_path))
            cursor = conn.cursor()
            
            now = datetime.now().isoformat()
            
            cursor.execute(
                'INSERT OR REPLACE INTO network_devices (ip_address, mac_address, device_type, first_seen, last_seen) VALUES (?, ?, ?, ?, ?)',
                (ip, mac, device_type, now, now)
            )
            
            conn.commit()
            conn.close()
            
        except Exception as e:
            logger.debug(f"Failed to log device: {e}")
    
    def get_dns_queries(self, hours: int = 24, limit: int = 100) -> List[Dict]:
        """Get DNS queries from last N hours"""
        try:
            conn = sqlite3.connect(str(self.db_path))
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            
            time_threshold = (datetime.now() - timedelta(hours=hours)).isoformat()
            
            cursor.execute(
                'SELECT * FROM dns_queries WHERE timestamp > ? ORDER BY timestamp DESC LIMIT ?',
                (time_threshold, limit)
            )
            
            results = [dict(row) for row in cursor.fetchall()]
            conn.close()
            
            return results
            
        except Exception as e:
            logger.error(f"Failed to get DNS queries: {e}")
            return []
    
    def get_http_traffic(self, hours: int = 24, limit: int = 100) -> List[Dict]:
        """Get HTTP traffic from last N hours"""
        try:
            conn = sqlite3.connect(str(self.db_path))
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            
            time_threshold = (datetime.now() - timedelta(hours=hours)).isoformat()
            
            cursor.execute(
                'SELECT * FROM http_traffic WHERE timestamp > ? ORDER BY timestamp DESC LIMIT ?',
                (time_threshold, limit)
            )
            
            results = [dict(row) for row in cursor.fetchall()]
            conn.close()
            
            return results
            
        except Exception as e:
            logger.error(f"Failed to get HTTP traffic: {e}")
            return []
    
    def get_devices(self) -> List[Dict]:
        """Get all discovered network devices"""
        try:
            conn = sqlite3.connect(str(self.db_path))
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            
            cursor.execute('SELECT * FROM network_devices ORDER BY last_seen DESC')
            
            results = [dict(row) for row in cursor.fetchall()]
            conn.close()
            
            return results
            
        except Exception as e:
            logger.error(f"Failed to get devices: {e}")
            return []
    
    def get_top_domains(self, hours: int = 24, limit: int = 20) -> List[tuple]:
        """Get top visited domains"""
        try:
            conn = sqlite3.connect(str(self.db_path))
            cursor = conn.cursor()
            
            time_threshold = (datetime.now() - timedelta(hours=hours)).isoformat()
            
            cursor.execute(
                '''SELECT destination_domain, COUNT(*) as count 
                   FROM dns_queries 
                   WHERE timestamp > ? 
                   GROUP BY destination_domain 
                   ORDER BY count DESC 
                   LIMIT ?''',
                (time_threshold, limit)
            )
            
            results = cursor.fetchall()
            conn.close()
            
            return results
            
        except Exception as e:
            logger.error(f"Failed to get top domains: {e}")
            return []
    
    def cleanup_old_records(self, retention_days: int = config.LOG_RETENTION_DAYS):
        """Clean up old database records"""
        try:
            conn = sqlite3.connect(str(self.db_path))
            cursor = conn.cursor()
            
            cutoff_date = (datetime.now() - timedelta(days=retention_days)).isoformat()
            
            cursor.execute('DELETE FROM dns_queries WHERE created_at < ?', (cutoff_date,))
            cursor.execute('DELETE FROM http_traffic WHERE created_at < ?', (cutoff_date,))
            
            deleted = cursor.rowcount
            conn.commit()
            conn.close()
            
            if deleted > 0:
                logger.info(f"Cleaned up {deleted} old records from database")
            
        except Exception as e:
            logger.error(f"Database cleanup failed: {e}")


class TrafficAnalyzer:
    """
    Real-time traffic analyzer
    """
    
    def __init__(self, interface: str, db: TrafficDatabase):
        """
        Initialize analyzer
        
        Args:
            interface: Network interface to analyze
            db: Database instance
        """
        self.interface = interface
        self.db = db
        self.analyzing = False
        self.analyzer_thread = None
        
        self.dns_count = defaultdict(int)
        self.http_count = defaultdict(int)
        self.packets_processed = 0
        
    def start_analysis(self) -> bool:
        """Start traffic analysis"""
        if self.analyzing:
            logger.warning("Analysis already running")
            return False
        
        self.analyzing = True
        self.analyzer_thread = threading.Thread(
            target=self._analysis_loop,
            daemon=True
        )
        self.analyzer_thread.start()
        
        logger.info("Traffic analysis started")
        return True
    
    def stop_analysis(self) -> bool:
        """Stop traffic analysis"""
        if not self.analyzing:
            return False
        
        self.analyzing = False
        
        if self.analyzer_thread:
            self.analyzer_thread.join(timeout=5)
        
        logger.info("Traffic analysis stopped")
        return True
    
    def _analysis_loop(self):
        """Main analysis loop"""
        try:
            sniff(
                iface=self.interface,
                prn=self._analyze_packet,
                store=False,
                stop_filter=lambda x: not self.analyzing
            )
        except Exception as e:
            logger.error(f"Analysis loop error: {e}")
        finally:
            self.analyzing = False
    
    def _analyze_packet(self, packet):
        """Analyze a single packet"""
        try:
            self.packets_processed += 1
            
            timestamp = datetime.now().isoformat()
            
            if packet.haslayer(IP):
                src_ip = packet[IP].src
                dst_ip = packet[IP].dst
                
                # Log device
                self.db.log_device(src_ip)
                
                # Analyze DNS
                if packet.haslayer(DNS):
                    self._analyze_dns(packet, timestamp, src_ip)
                
                # Analyze HTTP
                if packet.haslayer(TCP):
                    self._analyze_tcp(packet, timestamp, src_ip, dst_ip)
                    
        except Exception as e:
            logger.debug(f"Packet analysis error: {e}")
    
    def _analyze_dns(self, packet, timestamp: str, src_ip: str):
        """Analyze DNS packet"""
        try:
            dns_layer = packet[DNS]
            
            if dns_layer.qr == 0:  # Query
                for query in dns_layer.qd:
                    domain = query.qname.decode('utf-8', errors='ignore').rstrip('.')
                    self.db.log_dns_query(timestamp, src_ip, domain)
                    self.dns_count[domain] += 1
                    
        except Exception as e:
            logger.debug(f"DNS analysis failed: {e}")
    
    def _analyze_tcp(self, packet, timestamp: str, src_ip: str, dst_ip: str):
        """Analyze TCP packet for HTTP traffic"""
        try:
            tcp_layer = packet[TCP]
            
            # Check for HTTP ports
            if tcp_layer.dport in [80, 8000, 8080]:
                self.db.log_http_traffic(timestamp, src_ip, dst_ip, tcp_layer.dport)
                self.http_count[dst_ip] += 1
                
        except Exception as e:
            logger.debug(f"TCP analysis failed: {e}")
    
    def get_statistics(self) -> Dict:
        """Get analysis statistics"""
        return {
            "packets_processed": self.packets_processed,
            "dns_queries": len(self.dns_count),
            "http_connections": len(self.http_count),
            "analyzing": self.analyzing
        }
