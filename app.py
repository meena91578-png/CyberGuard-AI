from flask import Flask, render_template, request
from database import init_db,save_scan,get_history
import os
import tempfile
from qr_scanner import scan_qr_code
app = Flask(__name__)


@app.route("/")
def home():
    return render_template("index.html")

@app.route("/predict", methods=["POST"])
def predict():

    url = request.form.get("url", "").strip()

    if not url:
        return "Please enter a website URL."

    score, reasons = detect_phishing(url)
    save_scan(url, score, reasons)
    if score <= 20:
       risk_level = "Low Risk"
       risk_color = "green"

    elif score <= 50:
        risk_level = "Medium Risk"
        risk_color = "orange"

    else:
        risk_level = "High Risk"
        risk_color = "red"

    if not reasons:
        reasons = ["No suspicious URL indicators found"]

    return render_template(
        "result.html",
        score=score,
        reasons=reasons,
        scanned_url=url,
        risk_level=risk_level,
        risk_color=risk_color
    )


def detect_phishing(url):

    score = 0
    reasons = []

    if not url.lower().startswith("https://"):
        score += 15
        reasons.append("HTTPS is missing")

    if "@" in url:
        score += 25
        reasons.append("Suspicious @ symbol found")

    if len(url) > 75:
        score += 10
        reasons.append("URL is unusually long")

    if "login" in url.lower():
        score += 10
        reasons.append("Login-related URL detected")

    if url.count("-") >= 3:
        score += 10
        reasons.append("Multiple hyphens detected")

    score = min(score, 100)

    return score, reasons
@app.route("/history")
def history():
    records = get_history()
    return render_template("history.html", records=records)
@app.route("/qr-scanner")
def qr_scanner_page():
    return render_template("qr_scan.html")


@app.route("/qr-scan", methods=["POST"])
def qr_scan():

    uploaded_file = request.files.get("qr_image")

    if not uploaded_file or uploaded_file.filename == "":
        return "Please upload a QR code image."

    suffix = os.path.splitext(uploaded_file.filename)[1].lower()

    if suffix not in [".png", ".jpg", ".jpeg"]:
        return "Please upload a PNG or JPG image."

    temp_path = None

    try:
        with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as temp_file:
            temp_path = temp_file.name
            uploaded_file.save(temp_path)

        extracted_url = scan_qr_code(temp_path)

    finally:
        if temp_path and os.path.exists(temp_path):
            os.remove(temp_path)

    if not extracted_url:
        return "No QR code detected. Please upload a clear QR image."

    from urllib.parse import urlparse

    parsed_url = urlparse(extracted_url)

    if parsed_url.scheme not in ["http", "https"] or not parsed_url.netloc:
        return "This QR code does not contain a valid website URL."

    score, reasons = detect_phishing(extracted_url)

    save_scan(extracted_url, score, reasons)

    if score <= 25:
        risk_level = "Low Risk"
        risk_color = "green"
    elif score <= 50:
        risk_level = "Medium Risk"
        risk_color = "orange"
    else:
        risk_level = "High Risk"
        risk_color = "red"

    if not reasons:
        reasons = ["No suspicious URL indicators found"]

    return render_template(
        "result.html",
        score=score,
        reasons=reasons,
        scanned_url=extracted_url,
        risk_level=risk_level,
        risk_color=risk_color
    )
if __name__ == "__main__":
    init_db()
    app.run(debug=True)