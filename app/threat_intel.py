import requests

API_KEY = "c406de4e4765d1f9f544c832f83f65abc0e8022610b0ac8da756bedee24565008712f680602cb340"

def check_ip_reputation(ip):

    url = "https://api.abuseipdb.com/api/v2/check"

    headers = {
        "Key": API_KEY,
        "Accept": "application/json"
    }

    params = {
        "ipAddress": ip,
        "maxAgeInDays": 90
    }

    try:
        r = requests.get(url, headers=headers, params=params, timeout=5)
        data = r.json()

        return data["data"]["abuseConfidenceScore"]

    except:
        return 0


def risk_level(score):

    if score >= 70:
        return "HIGH"

    elif score >= 30:
        return "MEDIUM"

    else:
        return "LOW"
