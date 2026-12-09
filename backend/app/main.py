from .scan_service import save_test_scan, run_real_scan
from fastapi import FastAPI, Depends, HTTPException
from sqlalchemy.orm import Session
from sqlalchemy import text

from .security_analyzer import analyze_headers
from .tls_analyzer import analyze_tls
from .website_analyzer import create_security_report
from .database import get_db
from . import crud

app = FastAPI(
    title="KG Security Observatory",
    description="Security monitoring system for .kg websites",
    version="0.2.0"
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


@app.get("/health/database")
def database_health(db: Session = Depends(get_db)):
    db.execute(text("SELECT 1"))

    return {
        "database": "PostgreSQL",
        "status": "connected"
    }


@app.get("/analyze/test")
def test_security_analysis():
    test_headers = {
        "content-security-policy": "default-src 'self'",
        "strict-transport-security": "max-age=31536000",
        "x-content-type-options": "nosniff"
    }

    return {
        "website": "example.kg",
        "analysis_type": "HTTP Security Headers",
        "security_headers": analyze_headers(test_headers)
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
        "expiry_date": "2027-01-01T00:00:00+00:00",
        "days_remaining": 23
    }

    return create_security_report(
        hostname="example.kg",
        headers=test_headers,
        tls_result=test_tls
    )


@app.get("/websites")
def list_websites(db: Session = Depends(get_db)):
    websites = crud.get_websites(db)

    return [
        {
            "id": website.id,
            "domain": website.domain,
            "source": website.source,
            "created_at": website.created_at
        }
        for website in websites
    ]


@app.get("/websites/{website_id}/scans")
def list_website_scans(
    website_id: int,
    db: Session = Depends(get_db)
):
    from .models import Website

    website = db.get(Website, website_id)

    if website is None:
        raise HTTPException(
            status_code=404,
            detail="Website not found"
        )

    scans = crud.get_website_scans(db, website_id)

    return [
        {
            "id": scan.id,
            "website_id": scan.website_id,
            "scanned_at": scan.scanned_at,
            "https_enabled": scan.https_enabled,
            "certificate_valid": scan.certificate_valid,
            "tls_version": scan.tls_version,
            "certificate_expiry": scan.certificate_expiry,
            "scan_status": scan.scan_status,
            "error_message": scan.error_message,
            "security_headers": [
                {
                    "header_name": header.header_name,
                    "is_present": header.is_present,
                    "header_value": header.header_value
                }
                for header in scan.headers
            ]
        }
        for scan in scans
    ]
@app.post("/scans/test", status_code=201)
def create_test_scan(db: Session = Depends(get_db)):
    return save_test_scan(db)
@app.post("/scans/real/test", status_code=201)
def create_real_test_scan(
    db: Session = Depends(get_db)
):
    return run_real_scan(db, "example.com")