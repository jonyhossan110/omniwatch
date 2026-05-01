"""
OmniWatch Automated Reporting Module
Generates PDF reports of network surveillance data
"""

import logging
from typing import List, Dict, Optional
from datetime import datetime
from pathlib import Path

from fpdf import FPDF

import config

logger = logging.getLogger(__name__)


class PDFReportGenerator:
    """
    Generate professional PDF reports of network surveillance
    """
    
    def __init__(self, output_dir: Path = config.REPORT_DIR):
        """
        Initialize report generator
        
        Args:
            output_dir: Directory to save reports
        """
        self.output_dir = output_dir
        self.output_dir.mkdir(exist_ok=True)
    
    def generate_daily_report(
        self,
        devices: List[Dict],
        dns_queries: List[Dict],
        http_traffic: List[Dict],
        top_domains: List[tuple],
        summary: Dict
    ) -> Optional[Path]:
        """
        Generate comprehensive daily report
        
        Args:
            devices: List of discovered devices
            dns_queries: DNS query logs
            http_traffic: HTTP traffic logs
            top_domains: Top visited domains
            summary: Summary statistics
            
        Returns:
            Path to generated report or None
        """
        try:
            pdf = FPDF()
            pdf.add_page()
            
            # Title
            pdf.set_font("Helvetica", "B", 24)
            pdf.cell(0, 20, "OmniWatch Network Surveillance Report", ln=True, align="C")
            
            # Generate timestamp
            pdf.set_font("Helvetica", "", 10)
            pdf.cell(0, 10, f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", ln=True, align="C")
            
            pdf.ln(10)
            
            # ===== Executive Summary =====
            self._add_summary_section(pdf, summary)
            
            # ===== Active Devices =====
            self._add_devices_section(pdf, devices)
            
            # ===== Top Domains =====
            self._add_domains_section(pdf, top_domains)
            
            # ===== Recent DNS Activity =====
            self._add_dns_section(pdf, dns_queries[:50])
            
            # ===== Recent HTTP Traffic =====
            self._add_http_section(pdf, http_traffic[:50])
            
            # Save report
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            report_path = self.output_dir / f"omniwatch_report_{timestamp}.pdf"
            
            pdf.output(str(report_path))
            
            logger.info(f"Report generated: {report_path}")
            return report_path
            
        except Exception as e:
            logger.error(f"Report generation failed: {e}")
            return None
    
    def _add_summary_section(self, pdf: FPDF, summary: Dict):
        """Add executive summary section"""
        try:
            pdf.set_font("Helvetica", "B", 14)
            pdf.cell(0, 10, "Executive Summary", ln=True)
            pdf.set_font("Helvetica", "", 10)
            
            # Summary items
            items = [
                f"Total Devices: {summary.get('total_devices', 0)}",
                f"Total Bandwidth: {summary.get('total_bandwidth', 'N/A')}",
                f"Active Connections: {summary.get('active_connections', 0)}",
                f"DNS Queries: {summary.get('dns_queries', 0)}",
                f"HTTP Requests: {summary.get('http_requests', 0)}",
            ]
            
            for item in items:
                pdf.cell(0, 6, f"• {item}", ln=True)
            
            pdf.ln(5)
            
        except Exception as e:
            logger.debug(f"Summary section error: {e}")
    
    def _add_devices_section(self, pdf: FPDF, devices: List[Dict]):
        """Add network devices section"""
        try:
            pdf.set_font("Helvetica", "B", 14)
            pdf.cell(0, 10, "Network Devices", ln=True)
            pdf.set_font("Helvetica", "", 9)
            
            # Table header
            pdf.set_fill_color(200, 200, 200)
            pdf.cell(40, 6, "IP Address", border=1, fill=True)
            pdf.cell(40, 6, "MAC Address", border=1, fill=True)
            pdf.cell(50, 6, "Device Type", border=1, fill=True)
            pdf.cell(40, 6, "Last Seen", border=1, fill=True, ln=True)
            
            # Table rows
            for device in devices[:10]:
                ip = device.get('ip_address', 'N/A')[:10]
                mac = device.get('mac_address', 'N/A')[:12]
                dev_type = device.get('device_type', 'Unknown')[:15]
                last_seen = device.get('last_seen', 'N/A')[-8:]
                
                pdf.cell(40, 6, ip, border=1)
                pdf.cell(40, 6, mac, border=1)
                pdf.cell(50, 6, dev_type, border=1)
                pdf.cell(40, 6, last_seen, border=1, ln=True)
            
            pdf.ln(5)
            
        except Exception as e:
            logger.debug(f"Devices section error: {e}")
    
    def _add_domains_section(self, pdf: FPDF, top_domains: List[tuple]):
        """Add top domains section"""
        try:
            pdf.set_font("Helvetica", "B", 14)
            pdf.cell(0, 10, "Top Visited Domains", ln=True)
            pdf.set_font("Helvetica", "", 9)
            
            # Table header
            pdf.set_fill_color(200, 200, 200)
            pdf.cell(100, 6, "Domain", border=1, fill=True)
            pdf.cell(50, 6, "Queries", border=1, fill=True, ln=True)
            
            # Table rows
            for domain, count in top_domains[:15]:
                domain_str = str(domain)[:50]
                pdf.cell(100, 6, domain_str, border=1)
                pdf.cell(50, 6, str(count), border=1, ln=True)
            
            pdf.ln(5)
            
        except Exception as e:
            logger.debug(f"Domains section error: {e}")
    
    def _add_dns_section(self, pdf: FPDF, dns_queries: List[Dict]):
        """Add DNS activity section"""
        try:
            if not dns_queries:
                return
            
            # Add new page if needed
            pdf.set_font("Helvetica", "B", 12)
            pdf.cell(0, 10, "Recent DNS Queries", ln=True)
            pdf.set_font("Helvetica", "", 8)
            
            # Table header
            pdf.set_fill_color(220, 220, 220)
            pdf.cell(40, 5, "Source IP", border=1, fill=True)
            pdf.cell(70, 5, "Domain", border=1, fill=True)
            pdf.cell(50, 5, "Timestamp", border=1, fill=True, ln=True)
            
            # Table rows
            for query in dns_queries[:30]:
                src = query.get('source_ip', 'N/A')[:15]
                domain = query.get('destination_domain', 'N/A')[:35]
                time = query.get('timestamp', 'N/A')[-8:]
                
                pdf.cell(40, 5, src, border=1)
                pdf.cell(70, 5, domain, border=1)
                pdf.cell(50, 5, time, border=1, ln=True)
            
            pdf.ln(5)
            
        except Exception as e:
            logger.debug(f"DNS section error: {e}")
    
    def _add_http_section(self, pdf: FPDF, http_traffic: List[Dict]):
        """Add HTTP traffic section"""
        try:
            if not http_traffic:
                return
            
            pdf.set_font("Helvetica", "B", 12)
            pdf.cell(0, 10, "Recent HTTP Traffic", ln=True)
            pdf.set_font("Helvetica", "", 8)
            
            # Table header
            pdf.set_fill_color(220, 220, 220)
            pdf.cell(35, 5, "Source IP", border=1, fill=True)
            pdf.cell(35, 5, "Dest IP", border=1, fill=True)
            pdf.cell(40, 5, "Host", border=1, fill=True)
            pdf.cell(40, 5, "Timestamp", border=1, fill=True, ln=True)
            
            # Table rows
            for traffic in http_traffic[:30]:
                src = traffic.get('source_ip', 'N/A')[:13]
                dst = traffic.get('destination_ip', 'N/A')[:13]
                host = traffic.get('host_header', 'N/A')[:20]
                time = traffic.get('timestamp', 'N/A')[-8:]
                
                pdf.cell(35, 5, src, border=1)
                pdf.cell(35, 5, dst, border=1)
                pdf.cell(40, 5, host, border=1)
                pdf.cell(40, 5, time, border=1, ln=True)
            
            pdf.ln(5)
            
        except Exception as e:
            logger.debug(f"HTTP section error: {e}")
    
    def generate_summary_report(self, summary: Dict) -> Optional[Path]:
        """
        Generate quick summary report
        
        Args:
            summary: Summary statistics
            
        Returns:
            Path to generated report or None
        """
        try:
            pdf = FPDF()
            pdf.add_page()
            
            # Title
            pdf.set_font("Helvetica", "B", 20)
            pdf.cell(0, 15, "OmniWatch Summary Report", ln=True, align="C")
            
            pdf.set_font("Helvetica", "", 10)
            pdf.cell(0, 10, f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", ln=True, align="C")
            
            pdf.ln(10)
            
            # Summary stats
            pdf.set_font("Helvetica", "B", 12)
            
            for key, value in summary.items():
                pdf.cell(0, 8, f"{key}: {value}", ln=True)
            
            # Save report
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            report_path = self.output_dir / f"omniwatch_summary_{timestamp}.pdf"
            
            pdf.output(str(report_path))
            
            logger.info(f"Summary report generated: {report_path}")
            return report_path
            
        except Exception as e:
            logger.error(f"Summary report generation failed: {e}")
            return None
