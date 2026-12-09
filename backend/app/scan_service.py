
from datetime import datetime

from sqlalchemy.orm import Session

from .crud import create_website, save_security_scan
from .security_analyzer import analyze_headers, analyze_website
from .tls_analyzer import analyze_tls

def save_test_scan(db: Session):
    website = create_website(
        db,
        domain="example.com",
        source="test"
    )

    test_headers = {
        "content-security-policy": "default-src 'self'",
        "strict-transport-security": "max-age=31536000",
        "x-content-type-options": "nosniff"
    }

    header_results = analyze_headers(test_headers)

    headers = {
        name: {
            "is_present": status == "Present",
            "header_value": test_headers.get(name)
        }
        for name, status in header_results.items()
    }

    scan = save_security_scan(
        db=db,
        website_id=website.id,
        https_enabled=True,
        certificate_valid=True,
        tls_version="TLSv1.3",
        certificate_expiry=datetime.fromisoformat(
            "2027-01-01T00:00:00+00:00"
        ),
        scan_status="test",
        headers=headers
    )

    return {
        "message": "Test scan saved successfully",
        "website_id": website.id,
        "domain": website.domain,
        "scan_id": scan.id,
        "scan_status": scan.scan_status,
        "headers_checked": len(headers)
    }

def run_real_scan(db: Session, hostname: str):
    allowed_hosts = {"example.com"}

    if hostname not in allowed_hosts:
        raise ValueError("Website is not in the approved list")

    website = create_website(
        db,
        domain=hostname,
        source="test"
    )

    http_result = analyze_website(
        f"https://{hostname}"
    )

    tls_result = analyze_tls(hostname)

    headers = {}

    for name, status in http_result["security_headers"].items():
        headers[name] = {
            "is_present": (
                None if status == "Unknown"
                else status == "Present"
            ),
            "header_value": http_result["header_values"].get(name)
        }

    expiry_date = None

    if tls_result["expiry_date"]:
        expiry_date = datetime.fromisoformat(
            tls_result["expiry_date"]
        )

    errors = [
        error for error in [
            http_result.get("error_message"),
            tls_result.get("error_message")
        ]
        if error
    ]

    http_success = http_result["scan_status"] == "completed"
    tls_success = tls_result["certificate_valid"] is not None

    if http_success and tls_success:
        scan_status = "completed"
    elif http_success or tls_success:
        scan_status = "partial"
    else:
        scan_status = "failed"

    scan = save_security_scan(
        db=db,
        website_id=website.id,
        https_enabled=http_result["https_enabled"],
        certificate_valid=tls_result["certificate_valid"],
        tls_version=tls_result["tls_version"],
        certificate_expiry=expiry_date,
        scan_status=scan_status,
        error_message="; ".join(errors) if errors else None,
        headers=headers
    )

    return {
        "message": "Real scan saved",
        "website_id": website.id,
        "domain": hostname,
        "scan_id": scan.id,
        "scan_status": scan_status,
        "http_status": http_result["status_code"],
        "https_enabled": http_result["https_enabled"],
        "certificate_valid": tls_result["certificate_valid"],
        "tls_version": tls_result["tls_version"],
        "days_remaining": tls_result["days_remaining"],
        "security_headers": http_result["security_headers"]
    }
