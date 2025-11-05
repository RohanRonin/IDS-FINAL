#!/usr/bin/env python3
"""
Quick IDS Test - Non-interactive testing script
"""

import requests
import time
import socket
import threading

def run_comprehensive_test():
    base_url = "http://127.0.0.1:5000"
    
    print("🚀 Running comprehensive IDS test...")
    print("=" * 50)
    
    # Test 1: Web Attack Signatures
    print("1. Testing web attack detection...")
    attack_payloads = [
        ("SQL Injection", "/?id=1' OR '1'='1--"),
        ("SQL Injection", "/search?q='; DROP TABLE users; --"),  
        ("XSS Attack", "/?comment=<script>alert('xss')</script>"),
        ("XSS Attack", "/?msg=<img src=x onerror=alert(1)>"),
        ("Directory Traversal", "/file?path=../../../../etc/passwd"),
        ("Command Injection", "/?cmd=; cat /etc/passwd"),
    ]
    
    for attack_type, payload in attack_payloads:
        try:
            requests.get(f"{base_url}{payload}", timeout=2)
            print(f"   ✓ Sent {attack_type}")
            time.sleep(0.3)
        except:
            pass
    
    # Test 2: Suspicious User Agents
    print("2. Testing suspicious user agent detection...")
    suspicious_agents = [
        'sqlmap/1.4.0',
        'Nikto/2.1.6', 
        'Nmap Scripting Engine',
        'OWASP ZAP',
        'Burp Suite'
    ]
    
    for agent in suspicious_agents:
        try:
            headers = {'User-Agent': agent}
            requests.get(base_url, headers=headers, timeout=2)
            print(f"   ✓ Sent request with {agent}")
            time.sleep(0.3)
        except:
            pass
    
    # Test 3: Brute Force Simulation
    print("3. Testing brute force detection...")
    for i in range(15):
        try:
            data = {'username': f'user{i}', 'password': f'pass{i}'}
            requests.post(f"{base_url}/login", data=data, timeout=1)
            if i % 5 == 0:
                print(f"   ✓ Sent {i+1} login attempts")
            time.sleep(0.1)
        except:
            pass
    
    # Test 4: Port Scanning Simulation  
    print("4. Testing port scan detection...")
    def scan_port(port):
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(0.1)
            sock.connect_ex(('127.0.0.1', port))
            sock.close()
        except:
            pass
    
    common_ports = [21, 22, 23, 80, 135, 139, 443, 445, 3389]
    threads = []
    for port in common_ports:
        thread = threading.Thread(target=scan_port, args=(port,))
        threads.append(thread)
        thread.start()
        time.sleep(0.05)
    
    for thread in threads:
        thread.join()
    print(f"   ✓ Scanned {len(common_ports)} ports")
    
    # Test 5: Volume-based attacks
    print("5. Testing volume-based detection...")
    def make_request():
        try:
            requests.get(base_url, timeout=1)
        except:
            pass
    
    # Generate burst of requests
    threads = []
    for i in range(30):
        thread = threading.Thread(target=make_request)
        threads.append(thread)
        thread.start()
    
    for thread in threads:
        thread.join()
    print("   ✓ Generated request burst")
    
    print("\n⏳ Waiting for processing...")
    time.sleep(3)
    
    # Check Results
    print("\n📊 Checking IDS Results...")
    print("=" * 50)
    
    try:
        # System status
        response = requests.get(f"{base_url}/api/status", timeout=5)
        status = response.json()
        
        print(f"IDS Status: {status['status']}")
        print(f"Uptime: {int(status['stats']['uptime']//60)} minutes") 
        print(f"Total Alerts: {status['stats']['alert_stats']['total_alerts']}")
        
        # Alert statistics
        response = requests.get(f"{base_url}/api/alerts/statistics", timeout=5)
        alert_stats = response.json()
        
        print(f"Alerts Last Hour: {alert_stats.get('alerts_last_hour', 0)}")
        
        if alert_stats.get('by_severity'):
            print("Alert Breakdown by Severity:")
            for severity, count in alert_stats['by_severity'].items():
                print(f"  {severity.capitalize()}: {count}")
        
        if alert_stats.get('by_type'):
            print("Alert Breakdown by Type:")
            for alert_type, count in alert_stats['by_type'].items():
                print(f"  {alert_type}: {count}")
        
        # Recent alerts
        response = requests.get(f"{base_url}/api/alerts?limit=10", timeout=5)
        alerts_data = response.json()
        recent_alerts = alerts_data.get('alerts', [])
        
        if recent_alerts:
            print(f"\n📋 Recent Alerts ({len(recent_alerts)}):")
            for alert in recent_alerts:
                alert_type = alert.get('type', 'unknown')
                severity = alert.get('severity', 'unknown')  
                src_ip = alert.get('src_ip', 'unknown')
                name = alert.get('attack_name') or alert.get('message', 'Unknown')
                timestamp = alert.get('timestamp', '')
                print(f"  [{severity.upper()}] {alert_type}: {name} from {src_ip}")
        else:
            print("\n❗ No alerts detected")
            print("This might be due to:")
            print("- Packet capture limitations in this environment")
            print("- Signature detection not triggered by test patterns")
            print("- HTTP requests not being analyzed by detection engines")
            
        # Traffic stats
        response = requests.get(f"{base_url}/api/traffic/stats", timeout=5)
        traffic = response.json()
        
        print(f"\n📈 Traffic Statistics:")
        print(f"Packets Captured: {traffic.get('packets_captured', 0)}")
        print(f"Packets/Second: {traffic.get('packets_per_second', 0):.2f}")
        print(f"Alerts Generated: {traffic.get('alerts_generated', 0)}")
        
    except Exception as e:
        print(f"Error checking results: {e}")
    
    print(f"\n✅ Test completed!")
    print(f"🌐 View the dashboard at: {base_url}")
    print("   The dashboard shows real-time monitoring with charts and alerts")

if __name__ == "__main__":
    run_comprehensive_test()