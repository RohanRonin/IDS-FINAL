"""
Enhanced Alert Management System for Network IDS
Handles alert generation, logging, and notification with IP intelligence
"""

import json
import logging
import time
import threading
import os
from datetime import datetime
from typing import Dict, List, Optional, Callable
from collections import deque, defaultdict

class EnhancedAlertManager:
    """Enhanced alert manager with IP intelligence capabilities"""
    
    def __init__(self, config: Dict):
        self.config = config
        self.alerts = deque(maxlen=config.get('max_alerts_in_memory', 1000))
        self.alert_counts = defaultdict(int)
        self.recent_alerts = defaultdict(lambda: deque(maxlen=100))
        
        # Alert suppression to prevent flooding
        self.suppression_window = config.get('alert_suppression_window', 60)  # seconds
        self.max_alerts_per_window = config.get('max_alerts_per_window', 10)
        
        # Notification callbacks
        self.notification_callbacks = []
        
        # Initialize IP Intelligence Service (with fallback if not available)
        self.ip_intelligence = None
        self.enable_ip_enrichment = config.get('ip_intelligence', {}).get('enabled', True)
        
        if self.enable_ip_enrichment:
            try:
                # Import and initialize IP Intelligence Service
                from ip_intelligence import IPIntelligenceService
                self.ip_intelligence = IPIntelligenceService(config)
            except ImportError:
                self.enable_ip_enrichment = False
                print("IP Intelligence Service not available - running in basic mode")
        
        # Setup logging
        self._setup_logging()
        
        self.lock = threading.Lock()
        
    def _setup_logging(self):
        """Setup logging for alerts"""
        log_dir = self.config.get('log_directory', 'logs')
        os.makedirs(log_dir, exist_ok=True)
        
        # Setup alert logger
        self.alert_logger = logging.getLogger('ids_alerts')
        self.alert_logger.setLevel(logging.INFO)
        
        # File handler for alerts
        alert_file = os.path.join(log_dir, 'alerts.log')
        file_handler = logging.FileHandler(alert_file)
        file_handler.setLevel(logging.INFO)
        
        # JSON formatter for structured logging
        formatter = logging.Formatter('%(message)s')
        file_handler.setFormatter(formatter)
        
        self.alert_logger.addHandler(file_handler)
        
        # Setup general logger
        self.logger = logging.getLogger('ids_alert_manager')
        self.logger.setLevel(logging.INFO)
        
        # Console handler
        console_handler = logging.StreamHandler()
        console_handler.setLevel(logging.INFO)
        console_formatter = logging.Formatter(
            '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
        )
        console_handler.setFormatter(console_formatter)
        self.logger.addHandler(console_handler)
        
    def add_notification_callback(self, callback: Callable):
        """Add a callback function for alert notifications"""
        self.notification_callbacks.append(callback)
        
    def handle_signature_alert(self, alert_data: Dict):
        """Handle alert from signature engine"""
        alert = self._create_alert('signature', alert_data)
        self._process_alert(alert)
        
    def handle_anomaly_alert(self, alert_data: Dict):
        """Handle alert from anomaly detector"""
        alert = self._create_alert('anomaly', alert_data)
        self._process_alert(alert)
        
    def _create_alert(self, alert_type: str, data: Dict) -> Dict:
        """Create standardized alert object with optional IP intelligence"""
        current_time = time.time()
        
        base_alert = {
            'id': f"{alert_type[:3]}_{int(current_time * 1000)}",
            'type': alert_type,
            'timestamp': current_time,
            'datetime': datetime.fromtimestamp(current_time).isoformat(),
            'src_ip': data.get('src_ip', ''),
            'dst_ip': data.get('dst_ip', ''),
            'src_port': data.get('src_port', 0),
            'dst_port': data.get('dst_port', 0),
            'protocol': data.get('protocol', ''),
            'raw_data': data
        }
        
        if alert_type == 'signature':
            base_alert.update({
                'signature_id': data.get('signature_id', ''),
                'attack_name': data.get('attack_name', ''),
                'severity': data.get('severity', 'medium'),
                'description': data.get('description', ''),
                'confidence': data.get('confidence', 0.8)
            })
        else:  # anomaly
            base_alert.update({
                'alert_type': data.get('alert_type', ''),
                'message': data.get('message', ''),
                'severity': data.get('details', {}).get('severity', 'medium'),
                'details': data.get('details', {}),
                'confidence': data.get('confidence', 0.7)
            })
        
        # Enrich with IP intelligence if available
        if self.enable_ip_enrichment and self.ip_intelligence:
            self._enrich_alert_with_ip_intelligence(base_alert)
            
        return base_alert
        
    def _enrich_alert_with_ip_intelligence(self, alert: Dict):
        """Enrich alert with IP intelligence information"""
        try:
            # Get source IP information
            if alert['src_ip']:
                src_ip_info = self.ip_intelligence.get_ip_info(alert['src_ip'])
                alert['src_ip_info'] = src_ip_info
                
                # Adjust severity based on threat intelligence
                if src_ip_info.get('threat_score', 0) > 5:
                    alert['severity'] = self._escalate_severity(alert.get('severity', 'medium'))
                    alert['threat_enhanced'] = True
                    
                # Add threat context to description/message
                if src_ip_info.get('threat_categories'):
                    threat_context = f" [Threat Categories: {', '.join(src_ip_info['threat_categories'])}]"
                    if 'description' in alert:
                        alert['description'] += threat_context
                    elif 'message' in alert:
                        alert['message'] += threat_context
                        
            # Get destination IP information
            if alert['dst_ip']:
                dst_ip_info = self.ip_intelligence.get_ip_info(alert['dst_ip'])
                alert['dst_ip_info'] = dst_ip_info
                
        except Exception as e:
            self.logger.error(f"Error enriching alert with IP intelligence: {e}")
            # Don't let IP intelligence failures break alert processing
            pass
            
    def _escalate_severity(self, current_severity: str) -> str:
        """Escalate alert severity based on threat intelligence"""
        severity_order = ['low', 'medium', 'high', 'critical']
        try:
            current_index = severity_order.index(current_severity)
            # Escalate by one level, max critical
            return severity_order[min(current_index + 1, len(severity_order) - 1)]
        except ValueError:
            return 'medium'  # Default if current severity is unknown
            
    def _process_alert(self, alert: Dict):
        """Process and store alert"""
        with self.lock:
            # Check alert suppression
            if self._should_suppress_alert(alert):
                return
                
            # Add to storage
            self.alerts.append(alert)
            
            # Update statistics
            alert_key = f"{alert['type']}_{alert.get('attack_name', alert.get('alert_type', ''))}"
            self.alert_counts[alert_key] += 1
            self.recent_alerts[alert['src_ip']].append(alert)
            
            # Log alert
            self._log_alert(alert)
            
            # Send notifications
            self._send_notifications(alert)
            
    def _should_suppress_alert(self, alert: Dict) -> bool:
        """Check if alert should be suppressed to prevent flooding"""
        current_time = time.time()
        alert_key = f"{alert['src_ip']}_{alert.get('attack_name', alert.get('alert_type', ''))}"
        
        # Count recent alerts of same type from same source
        recent_count = 0
        cutoff_time = current_time - self.suppression_window
        
        for existing_alert in reversed(self.alerts):
            if existing_alert['timestamp'] < cutoff_time:
                break
                
            existing_key = f"{existing_alert['src_ip']}_{existing_alert.get('attack_name', existing_alert.get('alert_type', ''))}"
            if existing_key == alert_key:
                recent_count += 1
                
        return recent_count >= self.max_alerts_per_window
        
    def _log_alert(self, alert: Dict):
        """Log alert to file in JSON format with enhanced console output"""
        log_entry = json.dumps(alert, default=str)
        self.alert_logger.info(log_entry)
        
        # Enhanced console logging with optional IP intelligence
        severity_color = {
            'low': '\033[92m',      # Green
            'medium': '\033[93m',   # Yellow
            'high': '\033[91m',     # Red
            'critical': '\033[95m'  # Magenta
        }
        
        color = severity_color.get(alert['severity'], '\033[0m')
        reset_color = '\033[0m'
        
        # Build enhanced log message
        if alert['type'] == 'signature':
            base_message = (f"Signature Alert: {alert['attack_name']} "
                          f"from {alert['src_ip']}:{alert['src_port']} "
                          f"to {alert['dst_ip']}:{alert['dst_port']}")
        else:
            base_message = (f"Anomaly Alert: {alert['message']} "
                          f"from {alert['src_ip']}")
        
        # Add IP intelligence context if available
        ip_context = ""
        src_ip_info = alert.get('src_ip_info', {})
        if src_ip_info:
            location = []
            if src_ip_info.get('city'):
                location.append(src_ip_info['city'])
            if src_ip_info.get('country'):
                location.append(src_ip_info['country'])
            
            if location:
                ip_context += f" [Location: {', '.join(location)}]"
                
            if src_ip_info.get('isp'):
                ip_context += f" [ISP: {src_ip_info['isp']}]"
                
            if src_ip_info.get('threat_score', 0) > 0:
                ip_context += f" [Threat Score: {src_ip_info['threat_score']:.1f}/10]"
                
        message = f"{color}[{alert['severity'].upper()}] {base_message}{ip_context}{reset_color}"
        self.logger.info(message)
        
    def _send_notifications(self, alert: Dict):
        """Send alert notifications to registered callbacks"""
        for callback in self.notification_callbacks:
            try:
                callback(alert)
            except Exception as e:
                self.logger.error(f"Error in notification callback: {e}")
                
    def get_recent_alerts(self, limit: int = 100) -> List[Dict]:
        """Get recent alerts"""
        with self.lock:
            return list(self.alerts)[-limit:]
            
    def get_alerts_by_severity(self, severity: str) -> List[Dict]:
        """Get alerts filtered by severity"""
        with self.lock:
            return [alert for alert in self.alerts if alert['severity'] == severity]
            
    def get_alerts_by_type(self, alert_type: str) -> List[Dict]:
        """Get alerts filtered by type"""
        with self.lock:
            return [alert for alert in self.alerts if alert['type'] == alert_type]
            
    def get_alerts_by_ip(self, ip_address: str) -> List[Dict]:
        """Get alerts filtered by IP address"""
        with self.lock:
            alerts = [alert for alert in self.alerts 
                     if alert['src_ip'] == ip_address or alert['dst_ip'] == ip_address]
            
            # Sort by timestamp, newest first
            return sorted(alerts, key=lambda x: x['timestamp'], reverse=True)
                   
    def get_alert_statistics(self) -> Dict:
        """Get enhanced alert statistics with IP intelligence insights"""
        with self.lock:
            current_time = time.time()
            
            # Count alerts by time periods
            last_hour = current_time - 3600
            last_day = current_time - 86400
            
            alerts_last_hour = sum(1 for alert in self.alerts if alert['timestamp'] > last_hour)
            alerts_last_day = sum(1 for alert in self.alerts if alert['timestamp'] > last_day)
            
            # Count by severity
            severity_counts = defaultdict(int)
            for alert in self.alerts:
                severity_counts[alert['severity']] += 1
                
            # Count by type
            type_counts = defaultdict(int)
            for alert in self.alerts:
                type_counts[alert['type']] += 1
                
            # Enhanced statistics with IP intelligence
            source_counts = defaultdict(int)
            source_countries = defaultdict(int)
            threat_sources = defaultdict(int)
            source_info = {}  # Store IP info for sources
            
            for alert in self.alerts:
                if alert['timestamp'] > last_day:  # Only count recent alerts
                    source_counts[alert['src_ip']] += 1
                    
                    # Store IP info for top sources
                    if alert['src_ip'] not in source_info:
                        src_info = alert.get('src_ip_info', {})
                        source_info[alert['src_ip']] = {
                            'country': src_info.get('country', 'Unknown'),
                            'isp': src_info.get('isp', 'Unknown'),
                            'threat_score': src_info.get('threat_score', 0)
                        }
                    
                    # Count by country
                    src_info = alert.get('src_ip_info', {})
                    if src_info.get('country'):
                        source_countries[src_info['country']] += 1
                        
                    # Count threat sources
                    if src_info.get('threat_score', 0) > 5:
                        threat_sources[alert['src_ip']] += 1
                        
            # Prepare top sources with additional info
            top_sources_list = []
            for ip, count in sorted(source_counts.items(), key=lambda x: x[1], reverse=True)[:10]:
                info = source_info.get(ip, {})
                top_sources_list.append({
                    'ip': ip,
                    'alert_count': count,
                    'country': info.get('country', 'Unknown'),
                    'isp': info.get('isp', 'Unknown'),
                    'threat_score': info.get('threat_score', 0)
                })
            
            top_countries = [{'country': country, 'count': count} 
                           for country, count in sorted(source_countries.items(), 
                                                       key=lambda x: x[1], reverse=True)[:10]]
            
            top_threat_sources = sorted(threat_sources.items(), key=lambda x: x[1], reverse=True)[:5]
            
            # Calculate threat-enhanced alerts
            threat_enhanced_count = sum(1 for alert in self.alerts 
                                      if alert.get('threat_enhanced', False))
            
            return {
                'total_alerts': len(self.alerts),
                'alerts_last_hour': alerts_last_hour,
                'alerts_last_day': alerts_last_day,
                'by_severity': dict(severity_counts),
                'by_type': dict(type_counts),
                'top_alert_sources': [(item['ip'], item['alert_count']) for item in top_sources_list],  # Legacy format
                'top_sources': top_sources_list,  # Enhanced format
                'top_countries': top_countries,
                'top_threat_sources': top_threat_sources,
                'unique_sources': len(source_counts),
                'threat_enhanced_alerts': threat_enhanced_count,
                'ip_intelligence_enabled': self.enable_ip_enrichment
            }
            
    def get_ip_threat_report(self, ip_address: str) -> Dict:
        """Get comprehensive threat report for an IP address"""
        # Get detailed IP information
        ip_info = {}
        if self.ip_intelligence:
            try:
                ip_info = self.ip_intelligence.get_ip_info(ip_address)
            except Exception as e:
                self.logger.error(f"Error getting IP info for {ip_address}: {e}")
        
        # Get all alerts for this IP
        alerts = self.get_alerts_by_ip(ip_address)
        
        # Analyze alert patterns
        alert_analysis = {
            'total_alerts': len(alerts),
            'severity_distribution': defaultdict(int),
            'attack_types': defaultdict(int),
            'first_seen': None,
            'last_seen': None,
            'active_periods': []
        }
        
        if alerts:
            timestamps = [alert['timestamp'] for alert in alerts]
            alert_analysis['first_seen'] = min(timestamps)
            alert_analysis['last_seen'] = max(timestamps)
            
            for alert in alerts:
                alert_analysis['severity_distribution'][alert['severity']] += 1
                if alert['type'] == 'signature':
                    alert_analysis['attack_types'][alert.get('attack_name', 'Unknown')] += 1
                else:
                    alert_analysis['attack_types'][alert.get('alert_type', 'Anomaly')] += 1
        
        return {
            'ip_address': ip_address,
            'ip_intelligence': ip_info,
            'alert_analysis': dict(alert_analysis['severity_distribution']),
            'attack_types': dict(alert_analysis['attack_types']),
            'total_alerts': alert_analysis['total_alerts'],
            'first_seen': datetime.fromtimestamp(alert_analysis['first_seen']).isoformat() if alert_analysis['first_seen'] else None,
            'last_seen': datetime.fromtimestamp(alert_analysis['last_seen']).isoformat() if alert_analysis['last_seen'] else None,
            'threat_level': self._calculate_threat_level(ip_info, alert_analysis),
            'recommendations': self._generate_recommendations(ip_info, alert_analysis)
        }
        
    def _calculate_threat_level(self, ip_info: Dict, alert_analysis: Dict) -> str:
        """Calculate overall threat level for an IP"""
        score = 0
        
        # Base threat score from IP intelligence
        score += ip_info.get('threat_score', 0)
        
        # Alert frequency
        if alert_analysis['total_alerts'] > 50:
            score += 3
        elif alert_analysis['total_alerts'] > 10:
            score += 2
        elif alert_analysis['total_alerts'] > 3:
            score += 1
            
        # Severity of alerts
        severity_dist = alert_analysis.get('severity_distribution', {})
        critical_alerts = severity_dist.get('critical', 0)
        high_alerts = severity_dist.get('high', 0)
        
        score += critical_alerts * 2 + high_alerts * 1
        
        # Threat categories
        threat_categories = ip_info.get('threat_categories', [])
        score += len(threat_categories) * 0.5
        
        # Abuse confidence
        score += ip_info.get('abuse_confidence', 0) / 10
        
        # Determine threat level
        if score >= 8:
            return 'CRITICAL'
        elif score >= 5:
            return 'HIGH'
        elif score >= 3:
            return 'MEDIUM'
        elif score >= 1:
            return 'LOW'
        else:
            return 'MINIMAL'
            
    def _generate_recommendations(self, ip_info: Dict, alert_analysis: Dict) -> List[str]:
        """Generate security recommendations based on IP analysis"""
        recommendations = []
        
        threat_score = ip_info.get('threat_score', 0)
        total_alerts = alert_analysis['total_alerts']
        
        if threat_score > 7:
            recommendations.append("IMMEDIATE ACTION: Block this IP address at firewall level")
            recommendations.append("Consider reporting this IP to threat intelligence feeds")
            
        elif threat_score > 5:
            recommendations.append("HIGH PRIORITY: Consider blocking this IP address")
            recommendations.append("Increase monitoring for traffic from this IP")
            
        elif threat_score > 3:
            recommendations.append("MEDIUM PRIORITY: Monitor this IP closely")
            recommendations.append("Consider rate limiting for this IP")
            
        if total_alerts > 20:
            recommendations.append("Implement IP-based rate limiting")
            recommendations.append("Add this IP to watch list for pattern analysis")
            
        if ip_info.get('is_tor', False):
            recommendations.append("Traffic originates from Tor network - consider Tor-specific policies")
            
        if ip_info.get('is_proxy', False) or ip_info.get('is_vpn', False):
            recommendations.append("Traffic uses proxy/VPN - implement additional verification")
            
        if ip_info.get('country') and ip_info['country'] not in ['United States', 'Canada', 'United Kingdom']:
            recommendations.append(f"International traffic from {ip_info['country']} - verify if expected")
            
        threat_categories = ip_info.get('threat_categories', [])
        if 'malware_hosting' in threat_categories:
            recommendations.append("IP associated with malware hosting - block immediately")
        if 'botnet' in threat_categories:
            recommendations.append("IP part of botnet - implement comprehensive blocking")
            
        if not recommendations:
            recommendations.append("No immediate action required - continue monitoring")
            
        return recommendations
        
    def clear_old_alerts(self, days: int = 7):
        """Clear alerts older than specified days"""
        cutoff_time = time.time() - (days * 86400)
        
        with self.lock:
            # Filter out old alerts
            old_count = len(self.alerts)
            self.alerts = deque([alert for alert in self.alerts if alert['timestamp'] > cutoff_time],
                              maxlen=self.alerts.maxlen)
            new_count = len(self.alerts)
            
            self.logger.info(f"Cleared {old_count - new_count} old alerts")
            
    def export_alerts(self, filename: str, start_time: Optional[float] = None, 
                     end_time: Optional[float] = None) -> bool:
        """Export alerts to JSON file"""
        try:
            with self.lock:
                alerts_to_export = list(self.alerts)
                
            # Filter by time range if specified
            if start_time:
                alerts_to_export = [a for a in alerts_to_export if a['timestamp'] >= start_time]
            if end_time:
                alerts_to_export = [a for a in alerts_to_export if a['timestamp'] <= end_time]
                
            with open(filename, 'w') as f:
                json.dump(alerts_to_export, f, indent=2, default=str)
                
            self.logger.info(f"Exported {len(alerts_to_export)} alerts to {filename}")
            return True
            
        except Exception as e:
            self.logger.error(f"Error exporting alerts: {e}")
            return False

# Maintain backward compatibility
AlertManager = EnhancedAlertManager