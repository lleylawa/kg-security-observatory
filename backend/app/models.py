from sqlalchemy import (
    Column,
    Integer,
    String,
    Boolean,
    DateTime,
    Text,
    ForeignKey,
    UniqueConstraint,
    func
)
from sqlalchemy.orm import relationship

from .database import Base


class Website(Base):
    __tablename__ = "websites"

    id = Column(Integer, primary_key=True)
    domain = Column(String(255), unique=True, nullable=False)
    source = Column(String(255), nullable=True)

    created_at = Column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False
    )

    scans = relationship(
        "SecurityScan",
        back_populates="website",
        cascade="all, delete-orphan"
    )


class SecurityScan(Base):
    __tablename__ = "security_scans"

    id = Column(Integer, primary_key=True)

    website_id = Column(
        Integer,
        ForeignKey("websites.id"),
        nullable=False,
        index=True
    )

    scanned_at = Column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False
    )

    https_enabled = Column(Boolean, nullable=True)
    certificate_valid = Column(Boolean, nullable=True)
    tls_version = Column(String(50), nullable=True)

    certificate_expiry = Column(
        DateTime(timezone=True),
        nullable=True
    )

    scan_status = Column(String(50), nullable=False)
    error_message = Column(Text, nullable=True)

    website = relationship(
        "Website",
        back_populates="scans"
    )

    headers = relationship(
        "SecurityHeader",
        back_populates="scan",
        cascade="all, delete-orphan"
    )


class SecurityHeader(Base):
    __tablename__ = "security_headers"

    __table_args__ = (
        UniqueConstraint("scan_id", "header_name"),
    )

    id = Column(Integer, primary_key=True)

    scan_id = Column(
        Integer,
        ForeignKey("security_scans.id"),
        nullable=False,
        index=True
    )

    header_name = Column(String(255), nullable=False)
    is_present = Column(Boolean, nullable=True)
    header_value = Column(Text, nullable=True)

    scan = relationship(
        "SecurityScan",
        back_populates="headers"
    )