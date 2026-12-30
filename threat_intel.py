import os
import base64
import requests
from dotenv import load_dotenv

load_dotenv()

API_KEY = os.getenv("VIRUSTOTAL_API_KEY")

def check_url_threat(url):

    if not API_KEY:
        return {"error": "VirusTotal API key not configured."}

    url_id = base64.urlsafe_b64encode(
        url.encode()
    ).decode().strip("=")

    api_url = f"https://www.virustotal.com/api/v3/urls/{url_id}"

    headers = {
        "x-apikey": API_KEY
    }

    try:
        response = requests.get(
            api_url,
            headers=headers,
            timeout=15
        )

        if response.status_code == 404:
            return {"status": "Not Found",
                    "message": "URL not available in VirusTotal database."}

        response.raise_for_status()

        data = response.json()["data"]["attributes"]
        stats = data.get("last_analysis_stats", {})

        return {
            "status": "Found",
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "undetected": stats.get("undetected", 0)
        }

    except requests.RequestException:
        return {"error": "Unable to connect to VirusTotal."}