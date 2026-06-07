"""FADI Module: Metadata Scrubber | Category: OPSEC"""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))
from core.base_module import BaseModule

class FADIModule(BaseModule):
    name = "Metadata Scrubber"
    description = "Strips metadata from images and documents before sharing"
    category = "opsec"
    tags = ["opsec", "metadata", "privacy", "exif"]
    dependencies = ["Pillow"]

    def run(self, target=None, session=None, **kwargs):
        try:
            from PIL import Image
            import io
        except ImportError:
            return "Missing: pip install Pillow"

        path = input("  Enter file path: ").strip()
        if not path or not os.path.exists(path):
            return "  File not found."

        ext = os.path.splitext(path)[1].lower()
        out_path = path.replace(ext, f"_clean{ext}")

        if ext in [".jpg", ".jpeg", ".png", ".tiff", ".bmp", ".webp"]:
            try:
                img = Image.open(path)
                data = list(img.getdata())
                clean = Image.new(img.mode, img.size)
                clean.putdata(data)
                clean.save(out_path)
                original_size = os.path.getsize(path)
                clean_size = os.path.getsize(out_path)
                return (f"\n  [✓] Image metadata scrubbed\n"
                        f"  Original : {path} ({original_size:,} bytes)\n"
                        f"  Clean    : {out_path} ({clean_size:,} bytes)\n"
                        f"  Removed  : EXIF, GPS, camera info, timestamps\n")
            except Exception as e:
                return f"  Failed: {e}"
        else:
            return f"  Unsupported file type: {ext}\n  Supported: jpg, png, tiff, bmp, webp"
