#!/usr/bin/env python3
"""
Network-based Intrusion Detection System (IDS)
Main entry point for the IDS application
"""

import argparse
import sys
import os
import signal
import threading
import time
import platform

from ids_core import IDSCore
from web_dashboard import WebDashboard
from config_manager import ConfigManager

class IDSManager:
    def __init__(self):
        self.ids_core = None
        self.web_dashboard = None
        self.running = False
        
    def signal_handler(self, signum, frame):
        """Handle shutdown signals gracefully"""
        print("\nShutting down IDS...")
        self.running = False
        if self.ids_core:
            self.ids_core.stop()
        if self.web_dashboard:
            self.web_dashboard.stop()
        sys.exit(0)
    
    def start_ids(self, config_file, interface, web_mode=True):
        """Start the IDS with specified configuration"""
        try:
            # Load configuration
            config_manager = ConfigManager(config_file)
            config = config_manager.load_config()
            
            # Initialize IDS core
            self.ids_core = IDSCore(config, interface)
            
            # Start web dashboard if requested
            if web_mode:
                self.web_dashboard = WebDashboard(self.ids_core)
                dashboard_thread = threading.Thread(target=self.web_dashboard.run)
                dashboard_thread.daemon = True
                dashboard_thread.start()
                print(f"Web dashboard started on http://0.0.0.0:5000")
            
            # Start IDS monitoring
            print(f"Starting IDS monitoring on interface: {interface}")
            self.running = True
            self.ids_core.start()
            
            # Keep main thread alive
            while self.running:
                time.sleep(1)
                
        except Exception as e:
            print(f"Error starting IDS: {e}")
            sys.exit(1)
    
    def show_status(self):
        """Show current IDS status"""
        if self.ids_core:
            stats = self.ids_core.get_statistics()
            print("IDS Status:")
            print(f"  Packets captured: {stats.get('packets_captured', 0)}")
            print(f"  Alerts generated: {stats.get('alerts_generated', 0)}")
            print(f"  Signatures loaded: {stats.get('signatures_loaded', 0)}")
        else:
            print("IDS is not running")

def is_admin():
    """Cross-platform admin/root check"""
    try:
        if os.name == 'nt':
            import ctypes
            return ctypes.windll.shell32.IsUserAnAdmin()
        else:
            return os.geteuid() == 0
    except Exception:
        return False

def main():
    parser = argparse.ArgumentParser(description='Network-based Intrusion Detection System')
    parser.add_argument('-c', '--config', default='config/ids_config.json',
                      help='Configuration file path')
    parser.add_argument('-i', '--interface', default='Wi-Fi',
                      help='Network interface to monitor')
    parser.add_argument('-w', '--web', action='store_true', default=True,
                      help='Enable web dashboard (default: enabled)')
    parser.add_argument('--no-web', action='store_true',
                      help='Disable web dashboard')
    parser.add_argument('--status', action='store_true',
                      help='Show IDS status')
    
    args = parser.parse_args()
    
    # Check admin/root privileges
    if not is_admin():
        print("⚠️ Warning: IDS requires administrator/root privileges for packet capture.")
        print("Some features may not work properly.\n")

    ids_manager = IDSManager()
    
    # Set up signal handlers
    signal.signal(signal.SIGINT, ids_manager.signal_handler)
    signal.signal(signal.SIGTERM, ids_manager.signal_handler)
    
    if args.status:
        ids_manager.show_status()
        return
    
    web_mode = args.web and not args.no_web
    ids_manager.start_ids(args.config, args.interface, web_mode)

if __name__ == "__main__":
    main()
