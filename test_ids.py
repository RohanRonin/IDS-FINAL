#!/usr/bin/env python3
"""
IDS Testing Script
Generates various types of network traffic to test the IDS detection capabilities
"""

import requests
import socket
import time
import threading
import subprocess
import random
from urllib.parse import urlencode

class IDSTester:
    def __init__(self, target_host='127.0.0.1', web_port=5000):
        self.target_host = target_host
        self.web_port = web_port
        self.base_url = f"http://{target_host}:{web_port}"
        
    def test_web_attacks(self):
        """Generate web-based attack patterns"""
        print("🌐 Testing web attack detection...")
        
        # SQL Injection attempts
        sql_payloads = [
            "' OR '1'='1",
            "'; DROP TABLE users; --",
            "1' UNION SELECT * FROM passwords --",
            "admin'--",
            "' OR 1=1#"
        ]
        
        for payload in sql_payloads:
            try:
                # Test GET parameter injection
                params = {'id': payload, 'search': payload}
                requests.get(f"{self.base_url}/search", params=params, timeout=2)
                
                # Test POST data injection
                data = {'username': payload, 'password': payload}
                requests.post(f"{self.base_url}/login", data=data, timeout=2)
                
                print(f"   ✓ Sent SQL injection: {payload[:20]}...")
                time.sleep(0.5)
                
            except requests.exceptions.RequestException:
                pass  # Expected for non-existent endpoints
                
        # XSS attempts
        xss_payloads = [
            "<script>alert('XSS')</script>",
            "javascript:alert('XSS')",
            "<img src=x onerror=alert('XSS')>",
            "<svg onload=alert('XSS')>",
            "onclick=alert('XSS')"
        ]
        
        for payload in xss_payloads:
            try:
                params = {'comment': payload, 'message': payload}
                requests.get(f"{self.base_url}/comment", params=params, timeout=2)
                print(f"   ✓ Sent XSS attempt: {payload[:20]}...")
                time.sleep(0.5)
                
            except requests.exceptions.RequestException:
                pass
                
        # Directory traversal
        traversal_payloads = [
            "../../../../etc/passwd",
            "..\\..\\..\\windows\\system32\\config\\sam",
            "%2e%2e%2f%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd",
            "....//....//....//etc/passwd"
        ]
        
        for payload in traversal_payloads:
            try:
                requests.get(f"{self.base_url}/file", params={'path': payload}, timeout=2)
                print(f"   ✓ Sent directory traversal: {payload[:20]}...")
                time.sleep(0.5)
                
            except requests.exceptions.RequestException:
                pass
                
    def test_port_scanning(self):
        """Simulate port scanning activity"""
        print("🔍 Testing port scan detection...")
        
        common_ports = [21, 22, 23, 25, 53, 80, 110, 135, 139, 443, 445, 993, 995, 1723, 3389, 5060, 5900, 8080]
        
        def scan_port(port):
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(0.1)
                result = sock.connect_ex((self.target_host, port))
                sock.close()
                print(f"   ✓ Scanned port {port}")
            except:
                pass
                
        # Rapid port scanning
        threads = []
        for port in common_ports:
            thread = threading.Thread(target=scan_port, args=(port,))
            threads.append(thread)
            thread.start()
            time.sleep(0.05)  # Small delay between connections
            
        for thread in threads:
            thread.join()
            
    def test_brute_force_simulation(self):
        """Simulate brute force attempts"""
        print("🔐 Testing brute force detection...")
        
        # SSH brute force simulation (connect to port 22 multiple times)
        for i in range(15):
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(0.5)
                sock.connect_ex((self.target_host, 22))
                sock.close()
                print(f"   ✓ SSH connection attempt {i+1}")
                time.sleep(0.2)
            except:
                pass
                
        # Web brute force simulation
        usernames = ['admin', 'root', 'user', 'test', 'guest']
        passwords = ['password', '123456', 'admin', 'root', 'test']
        
        for username in usernames:
            for password in passwords:
                try:
                    data = {'username': username, 'password': password}
                    requests.post(f"{self.base_url}/login", data=data, timeout=1)
                    print(f"   ✓ Login attempt: {username}:{password}")
                    time.sleep(0.3)
                except requests.exceptions.RequestException:
                    pass
                    
    def test_suspicious_user_agents(self):
        """Test suspicious user agent detection"""
        print("🕵️ Testing suspicious user agent detection...")
        
        suspicious_agents = [
            'sqlmap/1.0',
            'Nikto/2.1.6',
            'Nmap Scripting Engine',
            'Burp Suite Professional',
            'OWASP ZAP',
            'w3af.org',
            'Acunetix',
            'Nessus'
        ]
        
        for agent in suspicious_agents:
            try:
                headers = {'User-Agent': agent}
                requests.get(self.base_url, headers=headers, timeout=2)
                print(f"   ✓ Sent request with agent: {agent}")
                time.sleep(0.5)
            except requests.exceptions.RequestException:
                pass
                
    def test_ddos_simulation(self):
        """Simulate DDoS-like traffic"""
        print("💥 Testing DDoS pattern detection...")
        
        def make_request():
            try:
                requests.get(self.base_url, timeout=1)
            except:
                pass
                
        # Create many concurrent requests
        threads = []
        for i in range(50):
            thread = threading.Thread(target=make_request)
            threads.append(thread)
            thread.start()
            if i % 10 == 0:
                print(f"   ✓ Sent {i+1} concurrent requests")
                
        for thread in threads:
            thread.join()
            
    def generate_ping_flood(self):
        """Generate ICMP ping flood"""
        print("📡 Testing ICMP flood detection...")
        
        try:
            # Send rapid ping packets
            for i in range(20):
                result = subprocess.run(['ping', '-c', '1', '-W', '1', self.target_host], 
                                      capture_output=True, timeout=2)
                print(f"   ✓ Ping {i+1} sent")
                time.sleep(0.1)
        except:
            print("   ⚠️ Ping flood test requires ping command")
            
    def check_ids_status(self):
        """Check IDS dashboard for detected alerts"""
        print("\n📊 Checking IDS Dashboard...")
        
        try:
            # Get system status
            response = requests.get(f"{self.base_url}/api/status", timeout=5)
            status_data = response.json()
            print(f"   IDS Status: {status_data.get('status', 'unknown')}")
            
            # Get alert statistics
            response = requests.get(f"{self.base_url}/api/alerts/statistics", timeout=5)
            alert_stats = response.json()
            print(f"   Total Alerts: {alert_stats.get('total_alerts', 0)}")
            print(f"   Alerts Last Hour: {alert_stats.get('alerts_last_hour', 0)}")
            
            if alert_stats.get('by_severity'):
                print("   Alert Breakdown:")
                for severity, count in alert_stats['by_severity'].items():
                    print(f"     {severity.capitalize()}: {count}")
                    
            # Get recent alerts
            response = requests.get(f"{self.base_url}/api/alerts?limit=10", timeout=5)
            alerts_data = response.json()
            recent_alerts = alerts_data.get('alerts', [])
            
            if recent_alerts:
                print(f"\n📋 Recent Alerts ({len(recent_alerts)}):")
                for alert in recent_alerts[-5:]:  # Show last 5
                    alert_type = alert.get('type', 'unknown')
                    severity = alert.get('severity', 'unknown')
                    src_ip = alert.get('src_ip', 'unknown')
                    name = alert.get('attack_name') or alert.get('message', 'Unknown')
                    print(f"   [{severity.upper()}] {alert_type}: {name} from {src_ip}")
            else:
                print("\n   No alerts detected yet. Try running more tests!")
                
        except Exception as e:
            print(f"   Error checking IDS status: {e}")
            
    def run_all_tests(self):
        """Run all test scenarios"""
        print("🚀 Starting comprehensive IDS testing...\n")
        
        # Run tests with delays between them
        self.test_web_attacks()
        time.sleep(2)
        
        self.test_port_scanning()
        time.sleep(2)
        
        self.test_brute_force_simulation()
        time.sleep(2)
        
        self.test_suspicious_user_agents()
        time.sleep(2)
        
        self.test_ddos_simulation()
        time.sleep(2)
        
        self.generate_ping_flood()
        time.sleep(3)
        
        # Check results
        self.check_ids_status()
        
        print(f"\n✅ Testing complete! Check the web dashboard at {self.base_url}")
        print("   Look for alerts in the Recent Alerts section and statistics updates.")

def main():
    print("Network IDS Testing Tool")
    print("=" * 50)
    
    tester = IDSTester()
    
    print("\nSelect test to run:")
    print("1. Web attacks (SQL injection, XSS, etc.)")
    print("2. Port scanning simulation")
    print("3. Brute force attempts")
    print("4. Suspicious user agents")
    print("5. DDoS simulation")
    print("6. ICMP flood")
    print("7. Check IDS status")
    print("8. Run all tests")
    print("0. Exit")
    
    while True:
        try:
            choice = input("\nEnter your choice (0-8): ").strip()
            
            if choice == '1':
                tester.test_web_attacks()
            elif choice == '2':
                tester.test_port_scanning()
            elif choice == '3':
                tester.test_brute_force_simulation()
            elif choice == '4':
                tester.test_suspicious_user_agents()
            elif choice == '5':
                tester.test_ddos_simulation()
            elif choice == '6':
                tester.generate_ping_flood()
            elif choice == '7':
                tester.check_ids_status()
            elif choice == '8':
                tester.run_all_tests()
                break
            elif choice == '0':
                print("Exiting...")
                break
            else:
                print("Invalid choice. Please try again.")
                
        except KeyboardInterrupt:
            print("\n\nTesting interrupted by user.")
            break
        except Exception as e:
            print(f"Error: {e}")

if __name__ == "__main__":
    main()