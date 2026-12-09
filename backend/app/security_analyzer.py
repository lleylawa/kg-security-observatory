
import httpx


SECURITY_HEADERS = [
    "content-security-policy",
    "strict-transport-security",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy"
]


def analyze_headers(headers):
    normalized_headers = {
        name.lower(): value
        for name, value in headers.items()
    }

    return {
        header: (
            "Present"
            if header in normalized_headers
            else "Missing"
        )
        for header in SECURITY_HEADERS
    }


def analyze_website(url):
    try:
        with httpx.Client(
            timeout=10.0,
            follow_redirects=False,
            trust_env=False
        ) as client:

            with client.stream("GET", url) as response:
                return {
                    "url": url,
                    "status_code": response.status_code,
                    "https_enabled": url.startswith("https://"),
                    "scan_status": "completed",
                    "security_headers": analyze_headers(
                        response.headers
                    ),
                    "header_values": {
                        name: response.headers.get(name)
                        for name in SECURITY_HEADERS
                    },
                    "error_message": None
                }

    except httpx.RequestError as error:
        return {
            "url": url,
            "status_code": None,
            "https_enabled": None,
            "scan_status": "failed",
            "security_headers": {
                name: "Unknown"
                for name in SECURITY_HEADERS
            },
            "header_values": {},
            "error_message": str(error)
        }
