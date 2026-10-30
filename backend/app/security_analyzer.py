
import httpx

SECURITY_HEADERS = [
    "content-security-policy",
    "strict-transport-security",
    "x-content-type-options",
    "referrer-policy",
    "x-frame-options",
]


def analyze_headers(headers):
    results = {}

    for header in SECURITY_HEADERS:
        if header in headers:
            results[header] = "Present"
        else:
            results[header] = "Missing"

    return results


def analyze_website(url):
    with httpx.Client(timeout=10.0) as client:
        response = client.get(url)

    return {
        "url": url,
        "status_code": response.status_code,
        "security_headers": analyze_headers(response.headers),
    }
