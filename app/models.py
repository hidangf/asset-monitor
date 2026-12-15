from datetime import datetime
from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    LargeBinary,
)
from sqlalchemy.orm import relationship
from .db import Base


class Asset(Base):
    __tablename__ = "assets"
    id = Column(Integer, primary_key=True)
    name = Column(String(100), nullable=False)
    ip_address = Column(String(45), nullable=False, unique=True)
    os_type = Column(String(32), nullable=False, default="unknown")
    purpose = Column(String(120), nullable=False, default="unspecified")
    criticality = Column(Integer, nullable=False, default=3)
    exposure = Column(String(16), nullable=False, default="unknown")
    platform = Column(String(80), nullable=False, default="unknown")
    description = Column(Text)
    created_at = Column(DateTime, default=datetime.utcnow)
    software = relationship(
        "Software", back_populates="asset", cascade="all, delete-orphan"
    )


class Software(Base):
    __tablename__ = "software"
    id = Column(Integer, primary_key=True)
    asset_id = Column(Integer, ForeignKey("assets.id"), nullable=False)
    vendor = Column(String(100), nullable=False)
    product = Column(String(150), nullable=False)
    version = Column(String(80))
    source = Column(String(60), nullable=False)
    observed_at = Column(DateTime, default=datetime.utcnow)
    confidence = Column(String(16), nullable=False, default="observed")
    asset = relationship("Asset", back_populates="software")


class Vulnerability(Base):
    __tablename__ = "vulnerabilities"
    cve_id = Column(String(20), primary_key=True)
    vendor = Column(String(100), nullable=False)
    product = Column(String(150), nullable=False)
    version_start = Column(String(80))
    version_end = Column(String(80))
    end_inclusive = Column(Boolean, default=False)
    cvss = Column(Float, nullable=False)
    epss = Column(Float, nullable=False, default=0)
    kev = Column(Boolean, default=False)
    impact = Column(String(8), nullable=False, default="C")
    conditions = Column(Text, nullable=False, default="")
    description = Column(Text, nullable=False)
    snapshot = Column(String(64), nullable=False)


class Evidence(Base):
    __tablename__ = 'vulnerability_evidence'
    cve_id = Column(String(20), ForeignKey('vulnerabilities.cve_id'), primary_key=True)
    cvss_known = Column(Boolean, nullable=True)
    cvss_version = Column(String(8), nullable=True)
    kev = Column(Boolean, nullable=True)
    kev_date = Column(String(10), nullable=True)
    kev_source = Column(Text, nullable=True)
    epss = Column(Float, nullable=True)
    epss_date = Column(String(10), nullable=True)
    epss_source = Column(Text, nullable=True)


class CpeRule(Base):
    __tablename__ = "cpe_rules"
    id = Column(Integer, primary_key=True)
    cve_id = Column(String(20), ForeignKey("vulnerabilities.cve_id"), nullable=False)
    vendor = Column(String(100), nullable=False)
    product = Column(String(150), nullable=False)
    version_start = Column(String(80))
    version_end = Column(String(80))
    end_inclusive = Column(Boolean, default=False)
    node_operator = Column(String(4), nullable=False, default="OR")
    criteria = Column(Text, nullable=False)


class CpeBounds(Base):
    __tablename__ = 'cpe_bounds'
    rule_id = Column(Integer, ForeignKey('cpe_rules.id'), primary_key=True)
    start_exclusive = Column(Boolean, nullable=False, default=False)
    exact_version = Column(String(80), nullable=True)


class CveConfiguration(Base):
    __tablename__ = 'cve_configurations'
    cve_id = Column(String(20), ForeignKey('vulnerabilities.cve_id'), primary_key=True)
    raw_json = Column(Text, nullable=False)


class Finding(Base):
    __tablename__ = "findings"
    id = Column(Integer, primary_key=True)
    asset_id = Column(Integer, ForeignKey("assets.id"), nullable=False)
    software_id = Column(Integer, ForeignKey("software.id"), nullable=False)
    cve_id = Column(String(20), ForeignKey("vulnerabilities.cve_id"), nullable=False)
    status = Column(String(24), nullable=False)
    priority = Column(Integer, nullable=False, default=0)
    threat = Column(Text, nullable=False)
    rationale = Column(Text, nullable=False)
    missing_data = Column(Text, nullable=False, default="")
    decision_source = Column(Text, nullable=True)
    decision_url = Column(Text, nullable=True)
    analyzed_at = Column(DateTime, default=datetime.utcnow)
    asset = relationship("Asset")
    software = relationship("Software")
    vulnerability = relationship("Vulnerability")


class SupplierAssessment(Base):
    """Exact package decision published or reviewed by a supplier."""

    __tablename__ = "supplier_assessments"
    id = Column(Integer, primary_key=True)
    cve_id = Column(String(20), ForeignKey("vulnerabilities.cve_id"), nullable=False)
    vendor = Column(String(100), nullable=False)
    product = Column(String(150), nullable=False)
    version = Column(String(80), nullable=False)
    platform = Column(String(80), nullable=False)
    status = Column(String(24), nullable=False)
    source = Column(Text, nullable=False)
    source_url = Column(Text, nullable=True)
    rationale = Column(Text, nullable=False)


class WebObservation(Base):
    __tablename__ = "web_observations"
    id = Column(Integer, primary_key=True)
    asset_id = Column(Integer, ForeignKey("assets.id"), nullable=False)
    url = Column(String(2048), nullable=False)
    status_code = Column(Integer, nullable=False)
    content_type = Column(String(255), nullable=False)
    bytes_observed = Column(Integer, nullable=False)
    page_title = Column(String(200))
    security_headers = Column(Text, nullable=False)
    observed_at = Column(DateTime, default=datetime.utcnow)
    asset = relationship("Asset")


class AuditEvent(Base):
    __tablename__ = "audit_events"
    id = Column(Integer, primary_key=True)
    event_type = Column(String(64), nullable=False)
    details = Column(Text, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)


class AssetConnection(Base):
    __tablename__ = "asset_connections"
    asset_id = Column(Integer, ForeignKey("assets.id"), primary_key=True)
    connection_type = Column(String(16), nullable=False)
    username = Column(String(100), nullable=True)
    ssh_host_fingerprint = Column(String(64), nullable=True)


class AuditRun(Base):
    __tablename__ = 'audit_runs'
    id = Column(Integer, primary_key=True)
    asset_id = Column(Integer, ForeignKey('assets.id'), nullable=False)
    method = Column(String(16), nullable=False)
    status = Column(String(20), nullable=False)
    details = Column(Text, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)


class AssetSecret(Base):
    __tablename__ = 'asset_secrets'
    asset_id = Column(Integer, ForeignKey('assets.id'), primary_key=True)
    ciphertext = Column(LargeBinary, nullable=False)


class Remediation(Base):
    __tablename__ = 'remediations'
    cve_id = Column(String(20), ForeignKey('vulnerabilities.cve_id'), primary_key=True)
    guidance = Column(Text, nullable=False)
    source = Column(Text, nullable=True)


class AuditSoftware(Base):
    __tablename__ = 'audit_software'
    audit_id = Column(Integer, ForeignKey('audit_runs.id'), primary_key=True)
    software_id = Column(Integer, ForeignKey('software.id'), primary_key=True)
