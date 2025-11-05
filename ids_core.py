"""
Core IDS Engine
Coordinates packet capture, signature detection, and anomaly detection
"""

import ctypes
import json
import threading
import time
import subprocess
import os
import signal
from typing import Dict, Any, Optional, Callable
from anomaly_detector import NetworkAnomalyDetector
from alert_manager import AlertManager
from config_manager import ConfigManager

class IDSCore:
    """Main IDS engine that coordinates all components"""
    
    def __init__(self, config: Dict[str, Any], interface: str):
        self.config = config
        self.interface = interface
        self.running = False
        
        # Statistics
        self.stats = {
            'packets_captured': 0,
            'alerts_generated': 0,
            'signatures_loaded': 0,
            'start_time': 0.0,
            'last_packet_time': 0.0
        }
        
        # Initialize components
        self.alert_manager = AlertManager(config.get('alerting', {}))
        self.anomaly_detector = None
        self.packet_capture_process = None
        
        # Load C++ shared library if available
        self.capture_lib = None
        self._load_capture_library()
        
        # Setup anomaly detector if enabled
        if config.get('anomaly_detection', {}).get('enable', True):
            self.anomaly_detector = NetworkAnomalyDetector(config.get('anomaly_detection', {}))
            self.anomaly_detector.set_alert_callback(self.alert_manager.handle_anomaly_alert)
            
        # Set up alert callbacks
        self.alert_manager.add_notification_callback(self._on_alert_generated)
        
        # Threading
        self.lock = threading.Lock()
        self.cleanup_thread = None
        
    def _load_capture_library(self):
        """Load the compiled C++ packet capture library"""
        try:
            # Try to load the shared library
            lib_path = './libpacket_capture.so'
            if os.path.exists(lib_path):
                self.capture_lib = ctypes.CDLL(lib_path)
                print("Loaded C++ packet capture library")
            else:
                print("C++ library not found, using Python fallback")
        except Exception as e:
            print(f"Error loading C++ library: {e}")
            print("Using Python fallback for packet capture")
            
    def start(self):
        """Start the IDS monitoring"""
        if self.running:
            return False
            
        print(f"Starting IDS on interface: {self.interface}")
        
        self.running = True
        self.stats['start_time'] = time.time()
        
        # Start packet capture
        if self.capture_lib:
            self._start_cpp_capture()
        else:
            self._start_python_capture()
            
        # Start cleanup thread
        self.cleanup_thread = threading.Thread(target=self._cleanup_worker)
        self.cleanup_thread.daemon = True
        self.cleanup_thread.start()
        
        print("IDS monitoring started")
        return True
        
    def stop(self):
        """Stop the IDS monitoring"""
        if not self.running:
            return
            
        print("Stopping IDS monitoring...")
        self.running = False
        
        # Stop packet capture
        if self.packet_capture_process:
            self.packet_capture_process.terminate()
            self.packet_capture_process.wait()
            
        print("IDS monitoring stopped")
        
    def _start_cpp_capture(self):
        """Start C++ packet capture using subprocess"""
        try:
            # Build command for C++ packet capture
            cmd = ['./packet_capture_main', self.interface]
            
            # Add signature file
            sig_file = self.config.get('signature_detection', {}).get('signature_file', 'config/attack_signatures.json')
            cmd.extend(['--signatures', sig_file])
            
            # Start the process
            self.packet_capture_process = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                universal_newlines=True
            )
            
            # Start thread to read output
            output_thread = threading.Thread(target=self._read_cpp_output)
            output_thread.daemon = True
            output_thread.start()
            
        except Exception as e:
            print(f"Error starting C++ capture: {e}")
            self._start_python_capture()
            
    def _start_python_capture(self):
        """Start Python-based packet capture using Scapy"""
        capture_thread = threading.Thread(target=self._python_capture_worker)
        capture_thread.daemon = True
        capture_thread.start()
        
    def _python_capture_worker(self):
        """Python packet capture worker using Scapy"""
        try:
            from scapy.all import sniff, IP, TCP, UDP
            
            def packet_handler(packet):
                if not self.running:
                    return
                    
                try:
                    if IP in packet:
                        # Extract packet information
                        packet_info = {
                            'src_ip': packet[IP].src,
                            'dst_ip': packet[IP].dst,
                            'protocol': packet[IP].proto,
                            'packet_size': len(packet),
                            'timestamp': time.time()
                        }
                        
                        # Extract port information if available
                        if TCP in packet:
                            packet_info['src_port'] = packet[TCP].sport
                            packet_info['dst_port'] = packet[TCP].dport
                        elif UDP in packet:
                            packet_info['src_port'] = packet[UDP].sport
                            packet_info['dst_port'] = packet[UDP].dport
                        else:
                            packet_info['src_port'] = 0
                            packet_info['dst_port'] = 0
                            
                        self._process_packet(packet_info)
                        
                except Exception as e:
                    print(f"Error processing packet: {e}")
                    
            # Start sniffing
            sniff(iface=self.interface, prn=packet_handler, store=0, stop_filter=lambda x: not self.running)
            
        except ImportError:
            print("Scapy not available, packet capture disabled")
        except Exception as e:
            print(f"Error in Python packet capture: {e}")
            
    def _read_cpp_output(self):
        """Read output from C++ packet capture process"""
        try:
            while self.running and self.packet_capture_process:
                line = self.packet_capture_process.stdout.readline()
                if not line:
                    break
                    
                try:
                    # Parse JSON output from C++ process
                    data = json.loads(line.strip())
                    
                    if data.get('type') == 'packet':
                        self._process_packet(data['packet_info'])
                    elif data.get('type') == 'alert':
                        self.alert_manager.handle_signature_alert(data['alert'])
                        
                except json.JSONDecodeError:
                    continue
                except Exception as e:
                    print(f"Error processing C++ output: {e}")
                    
        except Exception as e:
            print(f"Error reading C++ output: {e}")
            
    def _process_packet(self, packet_info: Dict):
        """Process a captured packet"""
        with self.lock:
            self.stats['packets_captured'] += 1
            self.stats['last_packet_time'] = time.time()
            
        # Send to anomaly detector
        if self.anomaly_detector:
            self.anomaly_detector.analyze_packet(packet_info)
            
        # Basic signature detection (if C++ not available)
        if not self.capture_lib:
            self._python_signature_detection(packet_info)
            
    def _python_signature_detection(self, packet_info: Dict):
        """Basic Python signature detection"""
        # Simple port scan detection
        suspicious_ports = [22, 23, 80, 443, 3389, 5432, 3306]
        dst_port = packet_info.get('dst_port', 0)
        
        if dst_port in suspicious_ports:
            # Check for rapid connections (simple heuristic)
            src_ip = packet_info.get('src_ip', '')
            if hasattr(self, '_connection_tracker'):
                if src_ip not in self._connection_tracker:
                    self._connection_tracker[src_ip] = []
                    
                current_time = time.time()
                self._connection_tracker[src_ip].append(current_time)
                
                # Remove old entries
                cutoff = current_time - 60  # 1 minute window
                self._connection_tracker[src_ip] = [
                    t for t in self._connection_tracker[src_ip] if t > cutoff
                ]
                
                # Check for suspicious activity
                if len(self._connection_tracker[src_ip]) > 10:  # More than 10 connections per minute
                    alert_data = {
                        'signature_id': 'rapid_connections',
                        'attack_name': 'Rapid Connection Attempts',
                        'severity': 'medium',
                        'src_ip': src_ip,
                        'dst_ip': packet_info.get('dst_ip', ''),
                        'src_port': packet_info.get('src_port', 0),
                        'dst_port': dst_port,
                        'protocol': 'tcp',
                        'description': f'Rapid connection attempts detected from {src_ip}'
                    }
                    self.alert_manager.handle_signature_alert(alert_data)
            else:
                self._connection_tracker = {}
                
    def _on_alert_generated(self, alert: Dict):
        """Callback when an alert is generated"""
        with self.lock:
            self.stats['alerts_generated'] += 1
            
    def _cleanup_worker(self):
        """Background cleanup worker"""
        cleanup_interval = self.config.get('general', {}).get('cleanup_interval', 3600)
        
        while self.running:
            time.sleep(cleanup_interval)
            
            if not self.running:
                break
                
            try:
                # Cleanup old data
                if self.anomaly_detector:
                    self.anomaly_detector.cleanup_old_data()
                    
                self.alert_manager.clear_old_alerts(days=7)
                
                print("Cleanup completed")
                
            except Exception as e:
                print(f"Error during cleanup: {e}")
                
    def get_statistics(self) -> Dict[str, Any]:
        """Get current IDS statistics"""
        with self.lock:
            current_time = time.time()
            uptime = current_time - self.stats['start_time'] if self.stats['start_time'] > 0 else 0
            
            stats = self.stats.copy()
            stats['uptime'] = uptime
            stats['packets_per_second'] = self.stats['packets_captured'] / uptime if uptime > 0 else 0
            
            # Add component statistics
            if self.anomaly_detector:
                stats['anomaly_stats'] = self.anomaly_detector.get_statistics()
                
            stats['alert_stats'] = self.alert_manager.get_alert_statistics()
            
            return stats
            
    def get_recent_alerts(self, limit: int = 100) -> list:
        """Get recent alerts"""
        return self.alert_manager.get_recent_alerts(limit)
        
    def export_data(self, filename: str) -> bool:
        """Export IDS data to file"""
        try:
            data = {
                'statistics': self.get_statistics(),
                'alerts': self.get_recent_alerts(1000),
                'config': self.config,
                'export_time': time.time()
            }
            
            with open(filename, 'w') as f:
                json.dump(data, f, indent=2, default=str)
                
            return True
            
        except Exception as e:
            print(f"Error exporting data: {e}")
            return False
