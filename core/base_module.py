"""
FADI Base Module
All modules inherit from this class
"""

class BaseModule:
    name = "Base Module"
    description = "Base class for all FADI modules"
    author = "Marcelo"
    version = "1.0.0"
    category = "misc"
    tags = []
    termux = True
    kali = True
    dependencies = []

    def run(self, target=None, session=None, **kwargs):
        raise NotImplementedError("Module must implement run()")

    def check_dependencies(self):
        missing = []
        for dep in self.dependencies:
            try:
                __import__(dep)
            except ImportError:
                missing.append(dep)
        return missing

    def install_dependencies(self):
        import subprocess
        missing = self.check_dependencies()
        if missing:
            print(f"[FADI] Installing: {', '.join(missing)}")
            subprocess.run(["pip", "install"] + missing)

    def info(self):
        return {
            "name": self.name,
            "description": self.description,
            "author": self.author,
            "version": self.version,
            "category": self.category,
            "tags": self.tags,
            "termux": self.termux,
            "kali": self.kali,
            "dependencies": self.dependencies
        }
