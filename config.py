"""
Configuration management for the Server Status Monitor application.
Handles reading and persisting monitor endpoints, alert settings, and preferences.
"""

import json
import os
from typing import Any, Dict, List

CONFIG_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "config.json")

DEFAULT_CONFIG: Dict[str, Any] = {
    "server_name": "Linux VPS (example.com)",
    "server_host": "192.0.2.10",
    "check_interval": 30,  # seconds
    "failure_threshold": 2,  # alert after 2 consecutive failures
    "sound_alerts": True,
    "toast_notifications": True,
    "minimize_to_tray": True,
    "start_minimized": False,
    "start_with_windows": False,
    "timeout_seconds": 6,
    "monitors": [
        {
            "id": "ping-vps",
            "name": "VPS Ping (ICMP)",
            "type": "ping",
            "target": "192.0.2.10",
            "enabled": True,
        },
        {
            "id": "ssh-vps",
            "name": "SSH Port 22",
            "type": "tcp",
            "target": "192.0.2.10",
            "port": 22,
            "enabled": True,
        },
        {
            "id": "portal-web",
            "name": "Portal Hub (example.com)",
            "type": "http",
            "target": "https://example.com",
            "expected_status": 200,
            "enabled": True,
        },
        {
            "id": "webapp-web",
            "name": "Web App 1",
            "type": "http",
            "target": "https://app1.example.com",
            "expected_status": 200,
            "enabled": True,
        },
        {
            "id": "apptwo-web",
            "name": "Web App 2",
            "type": "http",
            "target": "https://app2.example.com",
            "expected_status": 200,
            "enabled": True,
        },
        {
            "id": "rpg-web",
            "name": "Web App 3",
            "type": "http",
            "target": "https://app3.example.com",
            "expected_status": 200,
            "enabled": True,
        },
    ],
}


class ConfigManager:
    def __init__(self, file_path: str = CONFIG_FILE):
        self.file_path = file_path
        self.config = self.load()

    def load(self) -> Dict[str, Any]:
        """Loads configuration from JSON file or writes default if missing."""
        if os.path.exists(self.file_path):
            try:
                with open(self.file_path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    # Merge with default keys in case newer versions added keys
                    merged = DEFAULT_CONFIG.copy()
                    merged.update(data)
                    # Ensure monitors list is preserved
                    if "monitors" in data:
                        merged["monitors"] = data["monitors"]
                    return merged
            except Exception as e:
                print(f"Error loading config, falling back to defaults: {e}")
        self.save(DEFAULT_CONFIG)
        return DEFAULT_CONFIG.copy()

    def save(self, data: Dict[str, Any] = None) -> bool:
        """Saves current configuration to file."""
        if data is not None:
            self.config = data
        try:
            with open(self.file_path, "w", encoding="utf-8") as f:
                json.dump(self.config, f, indent=4)
            return True
        except Exception as e:
            print(f"Error saving config: {e}")
            return False

    def get(self, key: str, default: Any = None) -> Any:
        return self.config.get(key, default)

    def set(self, key: str, value: Any) -> None:
        self.config[key] = value
        self.save()

    def get_monitors(self) -> List[Dict[str, Any]]:
        return self.config.get("monitors", [])

    def save_monitors(self, monitors: List[Dict[str, Any]]) -> None:
        self.config["monitors"] = monitors
        self.save()
