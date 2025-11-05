"""
Configuration Manager for Network IDS
Handles loading and validation of configuration files
"""

import json
import os
import logging
from typing import Dict, Any, Optional

class ConfigManager:
    """Manages IDS configuration"""
    
    def __init__(self, config_file: str = 'config/ids_config.json'):
        self.config_file = config_file
        self.config = {}
        self.logger = logging.getLogger('ids_config')
        
    def load_config(self) -> Dict[str, Any]:
        """Load configuration from file"""
        try:
            if not os.path.exists(self.config_file):
                self.logger.warning(f"Config file {self.config_file} not found, using defaults")
                return self._get_default_config()
                
            with open(self.config_file, 'r') as f:
                self.config = json.load(f)
                
            # Validate and fill missing values with defaults
            self.config = self._validate_config(self.config)
            
            self.logger.info(f"Configuration loaded from {self.config_file}")
            return self.config
            
        except json.JSONDecodeError as e:
            self.logger.error(f"Error parsing config file: {e}")
            self.logger.info("Using default configuration")
            return self._get_default_config()
            
        except Exception as e:
            self.logger.error(f"Error loading config file: {e}")
            self.logger.info("Using default configuration")
            return self._get_default_config()
            
    def _get_default_config(self) -> Dict[str, Any]:
        """Get default configuration"""
        return {
            "general": {
                "interface": "eth0",
                "log_directory": "logs",
                "max_alerts_in_memory": 1000,
                "cleanup_interval": 3600
            },
            "packet_capture": {
                "buffer_size": 65536,
                "timeout": 1000,
                "filter": "",
                "promiscuous_mode": True
            },
            "signature_detection": {
                "signature_file": "config/attack_signatures.json",
                "enable_pattern_matching": True,
                "case_sensitive": False
            },
            "anomaly_detection": {
                "enable": True,
                "window_size": 300,
                "threshold": 3.0,
                "min_samples": 10,
                "detect_port_scans": True,
                "detect_ddos": True,
                "detect_volume_anomalies": True
            },
            "alerting": {
                "alert_suppression_window": 60,
                "max_alerts_per_window": 10,
                "severity_levels": ["low", "medium", "high", "critical"],
                "log_format": "json"
            },
            "web_dashboard": {
                "enable": True,
                "host": "0.0.0.0",
                "port": 5000,
                "refresh_interval": 5,
                "max_alerts_display": 100
            },
            "performance": {
                "max_packet_rate": 10000,
                "analysis_threads": 2,
                "memory_limit_mb": 512
            }
        }
        
    def _validate_config(self, config: Dict[str, Any]) -> Dict[str, Any]:
        """Validate configuration and fill missing values"""
        default_config = self._get_default_config()
        
        # Recursively merge with defaults
        return self._merge_configs(default_config, config)
        
    def _merge_configs(self, default: Dict, user: Dict) -> Dict:
        """Recursively merge user config with defaults"""
        result = default.copy()
        
        for key, value in user.items():
            if key in result and isinstance(result[key], dict) and isinstance(value, dict):
                result[key] = self._merge_configs(result[key], value)
            else:
                result[key] = value
                
        return result
        
    def save_config(self, config: Optional[Dict[str, Any]] = None) -> bool:
        """Save configuration to file"""
        try:
            config_to_save = config if config is not None else self.config
            
            # Ensure directory exists
            os.makedirs(os.path.dirname(self.config_file), exist_ok=True)
            
            with open(self.config_file, 'w') as f:
                json.dump(config_to_save, f, indent=4)
                
            self.logger.info(f"Configuration saved to {self.config_file}")
            return True
            
        except Exception as e:
            self.logger.error(f"Error saving config file: {e}")
            return False
            
    def get_section(self, section: str) -> Dict[str, Any]:
        """Get specific configuration section"""
        return self.config.get(section, {})
        
    def update_section(self, section: str, updates: Dict[str, Any]) -> bool:
        """Update specific configuration section"""
        try:
            if section not in self.config:
                self.config[section] = {}
                
            self.config[section].update(updates)
            return self.save_config()
            
        except Exception as e:
            self.logger.error(f"Error updating config section {section}: {e}")
            return False
            
    def validate_signature_file(self, signature_file: str) -> bool:
        """Validate signature file format"""
        try:
            if not os.path.exists(signature_file):
                self.logger.error(f"Signature file not found: {signature_file}")
                return False
                
            with open(signature_file, 'r') as f:
                data = json.load(f)
                
            if 'signatures' not in data or not isinstance(data['signatures'], list):
                self.logger.error("Invalid signature file format: missing 'signatures' array")
                return False
                
            # Validate each signature
            required_fields = ['id', 'name', 'description']
            for i, sig in enumerate(data['signatures']):
                for field in required_fields:
                    if field not in sig:
                        self.logger.error(f"Signature {i}: missing required field '{field}'")
                        return False
                        
            self.logger.info(f"Signature file validation passed: {len(data['signatures'])} signatures")
            return True
            
        except json.JSONDecodeError as e:
            self.logger.error(f"Invalid JSON in signature file: {e}")
            return False
        except Exception as e:
            self.logger.error(f"Error validating signature file: {e}")
            return False
            
    def get_interface_list(self) -> list:
        """Get list of available network interfaces"""
        try:
            import netifaces
            return netifaces.interfaces()
        except ImportError:
            # Fallback to basic interface detection
            try:
                import subprocess
                result = subprocess.run(['ip', 'link', 'show'], capture_output=True, text=True)
                interfaces = []
                for line in result.stdout.split('\n'):
                    if ':' in line and not line.startswith(' '):
                        interface = line.split(':')[1].strip().split('@')[0]
                        if interface and interface != 'lo':
                            interfaces.append(interface)
                return interfaces
            except:
                return ['eth0', 'wlan0', 'enp0s3']  # Common defaults
                
    def validate_interface(self, interface: str) -> bool:
        """Validate network interface exists"""
        available_interfaces = self.get_interface_list()
        return interface in available_interfaces
