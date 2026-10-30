
from backend.app.security_analyzer import analyze_headers


def test_all_headers_present():
    headers = {
        "content-security-policy": "default-src 'self'",
        "strict-transport-security": "max-age=31536000",
        "x-content-type-options": "nosniff",
        "referrer-policy": "strict-origin",
        "x-frame-options": "DENY"
    }

    result = analyze_headers(headers)

    assert all(value == "Present" for value in result.values())


def test_missing_headers():
    headers = {
        "content-security-policy": "default-src 'self'"
    }

    result = analyze_headers(headers)

    assert result["content-security-policy"] == "Present"
    assert result["strict-transport-security"] == "Missing"
    assert result["x-content-type-options"] == "Missing"


def test_empty_headers():
    headers = {}

    result = analyze_headers(headers)

    assert all(value == "Missing" for value in result.values())
