from flask import Flask, request, render_template
import requests
import time
import os
import base64

app = Flask(__name__)

# VirusTotal API key (set in Render environment variable)
VT_API_KEY = os.environ.get("VT_API_KEY")

def check_website(url):
    """Check website status and return clean messages."""
    try:
        response = requests.get(url, timeout=5)
        return {"status": "online", "code": response.status_code}
    except requests.exceptions.MissingSchema:
        return {"status": "error", "message": "Invalid URL format. Please include http or https."}
    except requests.exceptions.ConnectionError:
        return {"status": "error", "message": "Cannot connect to this website."}
    except requests.exceptions.Timeout:
        return {"status": "error", "message": "The website took too long to respond."}
    except requests.exceptions.RequestException:
        return {"status": "error", "message": "Unexpected error while checking website."}

def virustotal_scan(url):
    """Scan URL using VirusTotal API."""
    if not VT_API_KEY:
        return {"error": "VirusTotal API key not set."}

    try:
        # VirusTotal requires URL to be base64 encoded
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
        return {"error": "VirusTotal scan failed."}

@app.route("/", methods=["GET", "POST"])
def index():
    status = None
    vt_result = None

    if request.method == "POST":
        url = request.form.get("url")

        # Website check
        status = check_website(url)

        # VirusTotal scan
        vt_result = virustotal_scan(url)

    return render_template("index.html", status=status, vt=vt_result)

if __name__ == "__main__":
    app.run()
