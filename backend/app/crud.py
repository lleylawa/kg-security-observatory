from sqlalchemy.orm import Session

from .models import Website, SecurityScan, SecurityHeader


def get_website(db: Session, domain: str):
    return db.query(Website).filter(
        Website.domain == domain
    ).first()


def create_website(
    db: Session,
    domain: str,
    source: str = None
):
    existing = get_website(db, domain)

    if existing:
        return existing

    website = Website(
        domain=domain,
        source=source
    )

    db.add(website)
    db.commit()
    db.refresh(website)

    return website


def get_websites(db: Session):
    return db.query(Website).order_by(
        Website.domain
    ).all()


def get_website_scans(db: Session, website_id: int):
    return db.query(SecurityScan).filter(
        SecurityScan.website_id == website_id
    ).order_by(
        SecurityScan.scanned_at.desc()
    ).all()


def save_security_scan(
    db: Session,
    website_id: int,
    https_enabled=None,
    certificate_valid=None,
    tls_version=None,
    certificate_expiry=None,
    scan_status="completed",
    error_message=None,
    headers=None
):
    try:
        scan = SecurityScan(
            website_id=website_id,
            https_enabled=https_enabled,
            certificate_valid=certificate_valid,
            tls_version=tls_version,
            certificate_expiry=certificate_expiry,
            scan_status=scan_status,
            error_message=error_message
        )

        db.add(scan)
        db.flush()

        for name, details in (headers or {}).items():
            header = SecurityHeader(
                scan_id=scan.id,
                header_name=name,
                is_present=details.get("is_present"),
                header_value=details.get("header_value")
            )

            db.add(header)

        db.commit()
        db.refresh(scan)

        return scan

    except Exception:
        db.rollback()
        raise