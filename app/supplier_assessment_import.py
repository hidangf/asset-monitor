"""Import exact package conclusions from a supplier advisory snapshot."""

from .models import SupplierAssessment, Vulnerability

REQUIRED = {"cve_id", "product", "version", "status", "source", "rationale"}
STATUSES = {"confirmed", "not_affected", "insufficient_data"}


def validate(payload):
    if not isinstance(payload, dict) or payload.get("format") != "asset-monitor-supplier-assessments-v1":
        raise ValueError("unsupported supplier assessment format")
    rows = payload.get("assessments")
    if not isinstance(rows, list) or not rows:
        raise ValueError("assessments must be a non-empty list")
    for row in rows:
        if not isinstance(row, dict) or not REQUIRED <= row.keys():
            raise ValueError("assessment requires cve_id, product, version, status, source and rationale")
        if row["status"] not in STATUSES:
            raise ValueError("assessment status is invalid")
        if any(not isinstance(row[key], str) or not row[key].strip() for key in REQUIRED - {"status"}):
            raise ValueError("assessment text fields must be non-empty strings")
        if row.get("source_url") is not None and not isinstance(row["source_url"], str):
            raise ValueError("source_url must be a string")
    return rows


def import_payload(payload, db):
    rows = validate(payload)
    for row in rows:
        cve_id = row["cve_id"].upper()
        if not db.get(Vulnerability, cve_id):
            raise ValueError(f"unknown CVE: {cve_id}")
        existing = db.query(SupplierAssessment).filter_by(
            cve_id=cve_id, product=row["product"].strip().lower(),
            version=row["version"].strip(), source=row["source"].strip(),
        ).one_or_none()
        if existing is None:
            existing = SupplierAssessment(cve_id=cve_id, product=row["product"].strip().lower(), version=row["version"].strip(), source=row["source"].strip(), status=row["status"], rationale=row["rationale"].strip(), source_url=(row.get("source_url") or "").strip() or None)
            db.add(existing)
        else:
            existing.status = row["status"]
            existing.rationale = row["rationale"].strip()
            existing.source_url = (row.get("source_url") or "").strip() or None
    db.commit()
    return len(rows)
