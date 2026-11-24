"""ReconForge v5.0 - Configuration Manager.

Manages settings.yaml, tools.yaml, profiles.yaml, and legacy config.json imports.
"""

import json
import os
from pathlib import Path
from typing import Any, Dict, Optional
import yaml


class ConfigManager:
    """Loads and validates configuration files with intelligent fallbacks."""

    def __init__(self, config_dir: Optional[str] = None):
        if config_dir:
            self.config_dir = Path(config_dir).resolve()
        else:
            # Default to repo config directory
            self.config_dir = Path(__file__).resolve().parent.parent / "config"

        self.settings: Dict[str, Any] = {}
        self.tools: Dict[str, Any] = {}
        self.profiles: Dict[str, Any] = {}

        self.load_all()

    def load_all(self) -> None:
        """Loads all YAML configuration files and overlays legacy config if found."""
        self.settings = self._load_yaml("settings.yaml")
        self.tools = self._load_yaml("tools.yaml").get("tools", {})
        self.profiles = self._load_yaml("profiles.yaml").get("profiles", {})

        # Overlay legacy ~/.reconforge/config.json if available
        self._import_legacy_config()

    def _load_yaml(self, filename: str) -> Dict[str, Any]:
        filepath = self.config_dir / filename
        if not filepath.exists():
            return {}
        try:
            with open(filepath, "r", encoding="utf-8") as f:
                return yaml.safe_load(f) or {}
        except Exception as e:
            print(f"[Warning] Failed to load {filepath}: {e}")
            return {}

    def _import_legacy_config(self) -> None:
        """Imports API keys and webhook settings from v4.0 ~/.reconforge/config.json."""
        legacy_path = Path.home() / ".reconforge" / "config.json"
        if not legacy_path.exists():
            return

        try:
            with open(legacy_path, "r", encoding="utf-8") as f:
                legacy_data = json.load(f)

            # Overlay API keys if not already provided
            legacy_keys = legacy_data.get("api_keys", {})
            settings_keys = self.settings.setdefault("api_keys", {})
            for key, val in legacy_keys.items():
                if val and not settings_keys.get(key):
                    settings_keys[key] = val

            # Overlay notification hooks
            legacy_notif = legacy_data.get("notifications", {})
            notif_settings = self.settings.setdefault("notifications", {})
            if legacy_notif.get("telegram_bot_token") and not notif_settings.get("telegram", {}).get("bot_token"):
                notif_settings.setdefault("telegram", {})["bot_token"] = legacy_notif["telegram_bot_token"]
                notif_settings.setdefault("telegram", {})["chat_id"] = legacy_notif.get("telegram_chat_id", "")
            if legacy_notif.get("discord_webhook") and not notif_settings.get("discord", {}).get("webhook_url"):
                notif_settings.setdefault("discord", {})["webhook_url"] = legacy_notif["discord_webhook"]
            if legacy_notif.get("slack_webhook") and not notif_settings.get("slack", {}).get("webhook_url"):
                notif_settings.setdefault("slack", {})["webhook_url"] = legacy_notif["slack_webhook"]

        except Exception as e:
            # Silent fallback if legacy file is malformed
            pass

    def get_setting(self, path: str, default: Any = None) -> Any:
        """Retrieves a nested setting using dot notation, e.g. 'execution.max_parallel_jobs'."""
        keys = path.split(".")
        current = self.settings
        for k in keys:
            if isinstance(current, dict) and k in current:
                current = current[k]
            else:
                return default
        return current

    def get_tool(self, tool_name: str) -> Optional[Dict[str, Any]]:
        """Retrieves configuration for a specific tool."""
        return self.tools.get(tool_name)

    def get_profile(self, profile_name: str) -> Optional[Dict[str, Any]]:
        """Retrieves configuration for a scan profile."""
        return self.profiles.get(profile_name)

    def get_results_dir(self, target: Optional[str] = None) -> Path:
        """Returns the base results directory, resolved and expanded."""
        raw_dir = self.get_setting("paths.results_dir", "ReconForge_Results")
        base = Path(raw_dir).expanduser().resolve()
        base.mkdir(parents=True, exist_ok=True)
        return base
