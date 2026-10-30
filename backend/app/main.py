from .tls_analyzer import analyze_tls
from fastapi import FastAPI
from .security_analyzer import analyze_headers
from .website_analyzer import create_security_report

app = FastAPI(
    title="KG Security Observatory",
    description="Security monitoring system for .kg websites",
    version="0.1.0"
)


@app.get("/")
def home():
    return {
        "project": "KG Security Observatory",
        "status": "running",
        "message": "Backend is working!"
    }


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/analyze/test")
def test_security_analysis():

    # Example HTTP headers for testing
    test_headers = {
        "content-security-policy": "default-src 'self'",
        "strict-transport-security": "max-age=31536000",
        "x-content-type-options": "nosniff"
    }

    results = analyze_headers(test_headers)

    return {
        "website": "example.kg",
        "analysis_type": "HTTP Security Headers",
        "security_headers": results
    }

@app.get("/analyze/tls/test")
def test_tls_analysis():
    return analyze_tls("example.com")


@app.get("/analyze/report/test")
def test_full_report():
    test_headers = {
        "content-security-policy": "default-src 'self'",
        "strict-transport-security": "max-age=31536000",
        "x-content-type-options": "nosniff"
    }

    test_tls = {
        "certificate_valid": True,
        "tls_version": "TLSv1.3",
        "expiry_date": "2026-12-25T22:56:35+00:00",
        "days_remaining": 56
    }

    return create_security_report(
        hostname="example.kg",
        headers=test_headers,
        tls_result=test_tls
    )
