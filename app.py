from flask import Flask, request, render_template
import requests
import time
import os
import base64

app = Flask(__name__)

VT_API_KEY = os.environ.get("VT_API_KEY")

def virustotal_scan(url):
    """Scan URL using VirusTotal API v3."""
    if not VT_API_KEY:
        return {"error": "VirusTotal API key not set."}

    try:
        # Encode URL for VT lookup
        url_bytes = url.encode()
        url_b64 = base64.urlsafe_b64encode(url_bytes).decode().strip("=")

        report_url = f"https://www.virustotal.com/api/v3/urls/{url_b64}"
        headers = {"x-apikey": VT_API_KEY}

        response = requests.get(report_url, headers=headers, timeout=10)
        data = response.json()

        stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})

        return {
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "undetected": stats.get("undetected", 0)
        }

    except Exception as e:
        print(e)
        return {"error": "VirusTotal scan failed."}


def get_final_verdict(vt):
    """
    Produces a clean final decision:
    MALICIOUS / SUSPICIOUS / HARMLESS
    """
    if "error" in vt:
        return "ERROR"

    if vt["malicious"] > 0:
        return "MALICIOUS"

    if vt["suspicious"] > 0:
        return "SUSPICIOUS"

    return "HARMLESS"


@app.route("/", methods=["GET", "POST"])
def index():
    vt = None
    verdict = None

    if request.method == "POST":
        url = request.form.get("url")
        vt = virustotal_scan(url)
        verdict = get_final_verdict(vt)

    return render_template("index.html", vt=vt, verdict=verdict)

if __name__ == "__main__":
    app.run()
