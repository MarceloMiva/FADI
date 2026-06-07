"""FADI Module: Camera EXIF Geolocator | Category: Camera"""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))
from core.base_module import BaseModule

class FADIModule(BaseModule):
    name = "EXIF Geolocator"
    description = "Extracts GPS coordinates and metadata from camera images"
    category = "camera"
    tags = ["exif", "gps", "osint", "camera", "metadata"]
    dependencies = ["Pillow"]

    def _dms_to_decimal(self, dms, ref):
        try:
            d, m, s = dms
            d = d[0]/d[1] if isinstance(d, tuple) else d
            m = m[0]/m[1] if isinstance(m, tuple) else m
            s = s[0]/s[1] if isinstance(s, tuple) else s
            decimal = d + m/60 + s/3600
            if ref in ["S", "W"]:
                decimal = -decimal
            return round(decimal, 6)
        except Exception:
            return None

    def run(self, target=None, session=None, **kwargs):
        try:
            from PIL import Image
            from PIL.ExifTags import TAGS, GPSTAGS
        except ImportError:
            return "Missing: pip install Pillow"

        path = input("  Enter image path: ").strip()
        if not path or not os.path.exists(path):
            return "  File not found."

        try:
            img = Image.open(path)
            exif_raw = img._getexif()
        except Exception as e:
            return f"  Failed to read image: {e}"

        if not exif_raw:
            return "  No EXIF data found in this image."

        exif = {TAGS.get(k, k): v for k, v in exif_raw.items()}

        output = f"\n  ┌─ EXIF METADATA: {os.path.basename(path)} ───────\n"

        interesting = ["Make","Model","Software","DateTime","DateTimeOriginal",
                       "ExifImageWidth","ExifImageHeight","Orientation",
                       "Flash","FocalLength","ISOSpeedRatings","ExposureTime"]

        for field in interesting:
            if field in exif:
                output += f"  │  {field:<22}: {str(exif[field])[:50]}\n"

        # GPS data
        gps_raw = exif.get("GPSInfo", {})
        if gps_raw:
            gps = {GPSTAGS.get(k, k): v for k, v in gps_raw.items()}
            lat = self._dms_to_decimal(gps.get("GPSLatitude",[0,0,0]), gps.get("GPSLatitudeRef","N"))
            lon = self._dms_to_decimal(gps.get("GPSLongitude",[0,0,0]), gps.get("GPSLongitudeRef","E"))
            alt = gps.get("GPSAltitude")

            if lat and lon:
                output += f"  │\n  │  [GPS FOUND]\n"
                output += f"  │  Latitude  : {lat}\n"
                output += f"  │  Longitude : {lon}\n"
                if alt:
                    alt_val = alt[0]/alt[1] if isinstance(alt, tuple) else alt
                    output += f"  │  Altitude  : {round(alt_val, 1)}m\n"
                output += f"  │  Maps URL  : https://maps.google.com/?q={lat},{lon}\n"
            else:
                output += "  │\n  │  GPS tags present but no valid coordinates\n"
        else:
            output += "  │\n  │  No GPS data in this image\n"

        output += "  └────────────────────────────────────────────\n"
        if session:
            session["log"].append({"action": f"EXIF extracted: {os.path.basename(path)}"})
        return output
