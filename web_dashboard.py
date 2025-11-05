"""
Web Dashboard for Network IDS
Provides real-time monitoring interface
"""

from flask import Flask, render_template, jsonify, request
import json
import time
from datetime import datetime
from typing import Dict, Any, Optional

class WebDashboard:
    """Web-based dashboard for IDS monitoring"""
    
    def __init__(self, ids_core):
        self.ids_core = ids_core
        self.app = Flask(__name__)
        self.setup_routes()
        
    def setup_routes(self):
        """Setup Flask routes"""
        
        @self.app.route('/')
        def dashboard():
            """Main dashboard page"""
            return render_template('dashboard.html')
            
        @self.app.route('/api/status')
        def api_status():
            """Get IDS status"""
            try:
                stats = self.ids_core.get_statistics()
                return jsonify({
                    'status': 'running' if self.ids_core.running else 'stopped',
                    'stats': stats,
                    'timestamp': time.time()
                })
            except Exception as e:
                return jsonify({'error': str(e)}), 500
                
        @self.app.route('/api/alerts')
        def api_alerts():
            """Get recent alerts"""
            try:
                limit = request.args.get('limit', 100, type=int)
                severity = request.args.get('severity', None)
                alert_type = request.args.get('type', None)
                
                alerts = self.ids_core.get_recent_alerts(limit)
                
                # Filter by severity if specified
                if severity:
                    alerts = [a for a in alerts if a.get('severity') == severity]
                    
                # Filter by type if specified
                if alert_type:
                    alerts = [a for a in alerts if a.get('type') == alert_type]
                
                return jsonify({
                    'alerts': alerts,
                    'count': len(alerts),
                    'timestamp': time.time()
                })
            except Exception as e:
                return jsonify({'error': str(e)}), 500
                
        @self.app.route('/api/alerts/statistics')
        def api_alert_statistics():
            """Get alert statistics"""
            try:
                stats = self.ids_core.alert_manager.get_alert_statistics()
                return jsonify(stats)
            except Exception as e:
                return jsonify({'error': str(e)}), 500
                
        @self.app.route('/api/traffic/stats')
        def api_traffic_stats():
            """Get traffic statistics"""
            try:
                stats = self.ids_core.get_statistics()
                
                # Calculate rates
                current_time = time.time()
                uptime = stats.get('uptime', 1)
                
                traffic_stats = {
                    'packets_captured': stats.get('packets_captured', 0),
                    'packets_per_second': stats.get('packets_per_second', 0),
                    'alerts_generated': stats.get('alerts_generated', 0),
                    'uptime': uptime,
                    'last_packet_time': stats.get('last_packet_time', 0)
                }
                
                return jsonify(traffic_stats)
            except Exception as e:
                return jsonify({'error': str(e)}), 500
                
        @self.app.route('/api/config')
        def api_config():
            """Get current configuration"""
            try:
                return jsonify(self.ids_core.config)
            except Exception as e:
                return jsonify({'error': str(e)}), 500
                
        @self.app.route('/api/alerts/export')
        def api_export_alerts():
            """Export alerts to JSON"""
            try:
                filename = f"ids_alerts_{int(time.time())}.json"
                success = self.ids_core.alert_manager.export_alerts(filename)
                
                if success:
                    return jsonify({'success': True, 'filename': filename})
                else:
                    return jsonify({'error': 'Export failed'}), 500
                    
            except Exception as e:
                return jsonify({'error': str(e)}), 500
                
        @self.app.route('/api/top_sources')
        def api_top_sources():
            """Get top alert sources"""
            try:
                stats = self.ids_core.alert_manager.get_alert_statistics()
                top_sources = stats.get('top_alert_sources', [])
                
                return jsonify({
                    'top_sources': top_sources[:10],  # Top 10
                    'timestamp': time.time()
                })
            except Exception as e:
                return jsonify({'error': str(e)}), 500
                
        @self.app.route('/api/alerts/search')
        def api_search_alerts():
            """Search alerts by IP address"""
            try:
                ip_address = request.args.get('ip', '')
                
                if not ip_address:
                    return jsonify({'error': 'IP address required'}), 400
                    
                alerts = self.ids_core.alert_manager.get_alerts_by_ip(ip_address)
                
                return jsonify({
                    'alerts': alerts,
                    'count': len(alerts),
                    'ip_address': ip_address,
                    'timestamp': time.time()
                })
            except Exception as e:
                return jsonify({'error': str(e)}), 500
                
        @self.app.route('/api/system/info')
        def api_system_info():
            """Get system information"""
            try:
                import psutil
                import platform
                
                system_info = {
                    'platform': platform.system(),
                    'platform_release': platform.release(),
                    'platform_version': platform.version(),
                    'architecture': platform.machine(),
                    'processor': platform.processor(),
                    'cpu_count': psutil.cpu_count(),
                    'memory_total': psutil.virtual_memory().total,
                    'memory_available': psutil.virtual_memory().available,
                    'memory_percent': psutil.virtual_memory().percent,
                    'cpu_percent': psutil.cpu_percent(interval=1),
                    'timestamp': time.time()
                }
                
                return jsonify(system_info)
                
            except ImportError:
                # Fallback if psutil not available
                return jsonify({
                    'platform': 'Unknown',
                    'message': 'System monitoring not available',
                    'timestamp': time.time()
                })
            except Exception as e:
                return jsonify({'error': str(e)}), 500
        
    def run(self, host='0.0.0.0', port=5000, debug=False):
        """Run the web dashboard"""
        self.app.run(host=host, port=port, debug=debug, threaded=True)
        
    def stop(self):
        """Stop the web dashboard"""
        # Flask doesn't have a built-in stop method in development server
        # In production, this would be handled by the WSGI server
        pass
