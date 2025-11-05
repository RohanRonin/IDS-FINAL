"""
Anomaly Detection Engine for Network IDS
Uses statistical analysis to detect unusual traffic patterns
"""

import numpy as np
import pandas as pd
from collections import defaultdict, deque
import time
import threading
import json
from typing import Dict, List, Tuple, Optional

class NetworkAnomalyDetector:
    """Statistical anomaly detector for network traffic"""
    
    def __init__(self, config: Dict):
        self.config = config
        self.window_size = config.get('anomaly_window_size', 300)  # 5 minutes
        self.threshold_multiplier = config.get('anomaly_threshold', 3.0)
        self.min_samples = config.get('min_samples', 10)
        
        # Traffic statistics storage
        self.traffic_stats = defaultdict(lambda: {
            'packet_counts': deque(maxlen=self.window_size),
            'byte_counts': deque(maxlen=self.window_size),
            'connection_counts': deque(maxlen=self.window_size),
            'timestamps': deque(maxlen=self.window_size)
        })
        
        # Connection tracking
        self.active_connections = set()
        self.connection_stats = defaultdict(lambda: {
            'start_time': 0,
            'packet_count': 0,
            'byte_count': 0
        })
        
        # Port scan detection
        self.port_scan_tracker = defaultdict(lambda: {
            'contacted_ports': set(),
            'first_contact': 0,
            'last_contact': 0
        })
        
        # DDoS detection
        self.ddos_tracker = defaultdict(lambda: {
            'request_times': deque(maxlen=100),
            'unique_sources': set()
        })
        
        self.lock = threading.Lock()
        self.alert_callback = None
        
    def set_alert_callback(self, callback):
        """Set callback function for anomaly alerts"""
        self.alert_callback = callback
        
    def analyze_packet(self, packet_info: Dict):
        """Analyze a packet for anomalies"""
        current_time = time.time()
        
        with self.lock:
            # Update basic traffic statistics
            self._update_traffic_stats(packet_info, current_time)
            
            # Check for various anomaly types
            self._detect_volume_anomalies(packet_info, current_time)
            self._detect_port_scans(packet_info, current_time)
            self._detect_ddos_patterns(packet_info, current_time)
            self._detect_connection_anomalies(packet_info, current_time)
            
    def _update_traffic_stats(self, packet_info: Dict, timestamp: float):
        """Update traffic statistics for anomaly detection"""
        src_ip = packet_info.get('src_ip', '')
        dst_ip = packet_info.get('dst_ip', '')
        packet_size = packet_info.get('packet_size', 0)
        
        # Update global statistics
        self._add_to_stats('global', timestamp, 1, packet_size)
        
        # Update per-source statistics
        self._add_to_stats(f"src_{src_ip}", timestamp, 1, packet_size)
        
        # Update per-destination statistics
        self._add_to_stats(f"dst_{dst_ip}", timestamp, 1, packet_size)
        
    def _add_to_stats(self, key: str, timestamp: float, packet_count: int, byte_count: int):
        """Add statistics to tracking structures"""
        stats = self.traffic_stats[key]
        
        # Add current values
        stats['packet_counts'].append(packet_count)
        stats['byte_counts'].append(byte_count)
        stats['timestamps'].append(timestamp)
        
        # Clean old data (older than window)
        cutoff_time = timestamp - self.window_size
        while stats['timestamps'] and stats['timestamps'][0] < cutoff_time:
            stats['timestamps'].popleft()
            stats['packet_counts'].popleft()
            stats['byte_counts'].popleft()
            
    def _detect_volume_anomalies(self, packet_info: Dict, timestamp: float):
        """Detect traffic volume anomalies using statistical analysis"""
        src_ip = packet_info.get('src_ip', '')
        
        # Check source IP traffic volume
        key = f"src_{src_ip}"
        stats = self.traffic_stats[key]
        
        if len(stats['packet_counts']) >= self.min_samples:
            # Calculate statistics for packet rate
            recent_packets = list(stats['packet_counts'])[-10:]  # Last 10 data points
            historical_packets = list(stats['packet_counts'])[:-10]  # Earlier data
            
            if len(historical_packets) >= self.min_samples:
                mean_rate = np.mean(historical_packets)
                std_rate = np.std(historical_packets)
                current_rate = np.mean(recent_packets)
                
                # Check if current rate is anomalous
                if std_rate > 0:
                    z_score = (current_rate - mean_rate) / std_rate
                    if abs(z_score) > self.threshold_multiplier:
                        self._generate_anomaly_alert(
                            'traffic_volume_anomaly',
                            f"Unusual traffic volume from {src_ip}",
                            packet_info,
                            {
                                'z_score': z_score,
                                'current_rate': current_rate,
                                'normal_rate': mean_rate,
                                'severity': 'high' if abs(z_score) > 5 else 'medium'
                            }
                        )
                        
    def _detect_port_scans(self, packet_info: Dict, timestamp: float):
        """Detect port scanning activity"""
        src_ip = packet_info.get('src_ip', '')
        dst_port = packet_info.get('dst_port', 0)
        
        if dst_port > 0:
            tracker = self.port_scan_tracker[src_ip]
            tracker['contacted_ports'].add(dst_port)
            tracker['last_contact'] = timestamp
            
            if tracker['first_contact'] == 0:
                tracker['first_contact'] = timestamp
                
            # Check for port scan patterns
            time_window = timestamp - tracker['first_contact']
            port_count = len(tracker['contacted_ports'])
            
            # Port scan criteria: many ports in short time
            if time_window < 60 and port_count > 20:  # 20+ ports in 1 minute
                self._generate_anomaly_alert(
                    'port_scan_detected',
                    f"Port scan detected from {src_ip}",
                    packet_info,
                    {
                        'ports_scanned': port_count,
                        'time_window': time_window,
                        'severity': 'high'
                    }
                )
                
                # Reset tracker to avoid duplicate alerts
                tracker['contacted_ports'].clear()
                tracker['first_contact'] = timestamp
                
    def _detect_ddos_patterns(self, packet_info: Dict, timestamp: float):
        """Detect potential DDoS attack patterns"""
        dst_ip = packet_info.get('dst_ip', '')
        src_ip = packet_info.get('src_ip', '')
        
        tracker = self.ddos_tracker[dst_ip]
        tracker['request_times'].append(timestamp)
        tracker['unique_sources'].add(src_ip)
        
        # Clean old requests (older than 1 minute)
        cutoff_time = timestamp - 60
        while tracker['request_times'] and tracker['request_times'][0] < cutoff_time:
            tracker['request_times'].popleft()
            
        # Check for DDoS patterns
        request_rate = len(tracker['request_times'])
        unique_sources = len(tracker['unique_sources'])
        
        # High request rate from multiple sources
        if request_rate > 100 and unique_sources > 10:
            self._generate_anomaly_alert(
                'ddos_detected',
                f"Potential DDoS attack against {dst_ip}",
                packet_info,
                {
                    'request_rate': request_rate,
                    'unique_sources': unique_sources,
                    'severity': 'critical'
                }
            )
            
    def _detect_connection_anomalies(self, packet_info: Dict, timestamp: float):
        """Detect unusual connection patterns"""
        src_ip = packet_info.get('src_ip', '')
        dst_ip = packet_info.get('dst_ip', '')
        protocol = packet_info.get('protocol', 0)
        
        # Create connection identifier
        conn_id = f"{src_ip}:{dst_ip}:{protocol}"
        
        # Track connection
        if conn_id not in self.connection_stats:
            self.connection_stats[conn_id]['start_time'] = timestamp
            
        self.connection_stats[conn_id]['packet_count'] += 1
        self.connection_stats[conn_id]['byte_count'] += packet_info.get('packet_size', 0)
        
        # Check for long-duration connections
        duration = timestamp - self.connection_stats[conn_id]['start_time']
        if duration > 3600:  # 1 hour
            packet_count = self.connection_stats[conn_id]['packet_count']
            if packet_count < 10:  # Very few packets over long time
                self._generate_anomaly_alert(
                    'suspicious_connection',
                    f"Long-duration, low-activity connection detected",
                    packet_info,
                    {
                        'duration': duration,
                        'packet_count': packet_count,
                        'severity': 'medium'
                    }
                )
                
    def _generate_anomaly_alert(self, alert_type: str, message: str, packet_info: Dict, details: Dict):
        """Generate an anomaly alert"""
        if self.alert_callback:
            alert = {
                'type': 'anomaly',
                'alert_type': alert_type,
                'message': message,
                'timestamp': time.time(),
                'src_ip': packet_info.get('src_ip', ''),
                'dst_ip': packet_info.get('dst_ip', ''),
                'src_port': packet_info.get('src_port', 0),
                'dst_port': packet_info.get('dst_port', 0),
                'protocol': packet_info.get('protocol', 0),
                'details': details
            }
            self.alert_callback(alert)
            
    def get_statistics(self) -> Dict:
        """Get current anomaly detection statistics"""
        with self.lock:
            return {
                'tracked_ips': len(self.traffic_stats),
                'active_connections': len(self.connection_stats),
                'port_scan_sources': len(self.port_scan_tracker),
                'ddos_targets': len(self.ddos_tracker)
            }
            
    def cleanup_old_data(self):
        """Clean up old tracking data to prevent memory leaks"""
        current_time = time.time()
        cutoff_time = current_time - (self.window_size * 2)
        
        with self.lock:
            # Clean old connection stats
            expired_connections = []
            for conn_id, stats in self.connection_stats.items():
                if stats['start_time'] < cutoff_time:
                    expired_connections.append(conn_id)
                    
            for conn_id in expired_connections:
                del self.connection_stats[conn_id]
                
            # Clean old port scan tracking
            expired_scanners = []
            for ip, tracker in self.port_scan_tracker.items():
                if tracker['last_contact'] < cutoff_time:
                    expired_scanners.append(ip)
                    
            for ip in expired_scanners:
                del self.port_scan_tracker[ip]
