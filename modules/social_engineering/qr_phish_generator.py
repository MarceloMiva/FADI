"""FADI Module: QR Code Generator | Category: Social Engineering"""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))
from core.base_module import BaseModule

class FADIModule(BaseModule):
    name = "QR Code Generator"
    description = "Generates QR codes for URLs — useful for phishing simulation campaigns"
    category = "social_engineering"
    tags = ["qr code", "phishing simulation", "awareness", "social engineering"]
    dependencies = ["qrcode", "Pillow"]

    def run(self, target=None, session=None, **kwargs):
        try:
            import qrcode
        except ImportError:
            return "Missing: pip install qrcode[pil] Pillow"

        url = input("  Enter URL for QR code: ").strip()
        if not url:
            return "No URL provided."

        label = input("  Label for filename (optional): ").strip().replace(" ","_") or "qr_code"

        qr = qrcode.QRCode(
            version=1,
            error_correction=qrcode.constants.ERROR_CORRECT_H,
            box_size=10,
            border=4,
        )
        qr.add_data(url)
        qr.make(fit=True)

        img = qr.make_image(fill_color="black", back_color="white")
        os.makedirs("reports", exist_ok=True)
        out_path = f"reports/{label}.png"
        img.save(out_path)

        output  = f"\n  QR code generated: {out_path}\n"
        output += f"  URL encoded: {url}\n"
        output += f"  Use in phishing simulation campaigns only.\n"

        if session:
            session["log"].append({"action": f"QR code generated: {url}"})
        return output
