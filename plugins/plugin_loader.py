"""FADI Plugin Loader — discovers and runs plugin wrappers"""
import os, importlib.util
from pathlib import Path

PLUGINS_DIR = Path(__file__).parent

class PluginLoader:
    def __init__(self):
        self.plugins = {}
        self._discover()

    def _discover(self):
        for f in PLUGINS_DIR.glob("*.py"):
            if f.name.startswith("_") or f.name == "plugin_loader.py":
                continue
            spec = importlib.util.spec_from_file_location(f.stem, f)
            try:
                mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(mod)
                # Find plugin class
                for name in dir(mod):
                    obj = getattr(mod, name)
                    if isinstance(obj, type) and hasattr(obj, "run") and hasattr(obj, "available"):
                        instance = obj()
                        self.plugins[instance.name] = instance
            except Exception:
                pass

    def list_plugins(self):
        return [(name, p.available()) for name, p in self.plugins.items()]

    def run(self, name, target=None):
        plugin = self.plugins.get(name)
        if not plugin:
            return f"Plugin '{name}' not found."
        if not plugin.available():
            return f"{name} is not installed on this system."
        return plugin.run(target=target)
