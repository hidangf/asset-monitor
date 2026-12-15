"""Import exact package conclusions from a supplier advisory snapshot."""

from .models import SupplierAssessment, Vulnerability

REQUIRED = {"cve_id", "vendor", "product", "version", "platform", "status", "source", "rationale"}
STATUSES = {"confirmed", "not_affected", "insufficient_data"}


def validate(payload):
    if not isinstance(payload, dict) or payload.get("format") != "asset-monitor-supplier-assessments-v1":
        raise ValueError("unsupported supplier assessment format")
    rows = payload.get("assessments")
    if not isinstance(rows, list) or not rows:
        raise ValueError("assessments must be a non-empty list")
    for row in rows:
        if not isinstance(row, dict) or not REQUIRED <= row.keys():
            raise ValueError("assessment requires cve_id, vendor, product, version, platform, status, source and rationale")
        if row["status"] not in STATUSES:
            raise ValueError("assessment status is invalid")
        if any(not isinstance(row[key], str) or not row[key].strip() for key in REQUIRED - {"status"}):
            raise ValueError("assessment text fields must be non-empty strings")
        if row['vendor'].strip().lower() == 'unknown':
            raise ValueError('supplier assessment vendor must identify the package origin')
        if row['platform'].strip().lower() == 'unknown':
            raise ValueError('supplier assessment platform must be identified')
        if row.get("source_url") is not None and not isinstance(row["source_url"], str):
            raise ValueError("source_url must be a string")
    contexts = set()
    for row in rows:
        context = (
            row['cve_id'].upper(), row['vendor'].strip().lower(), row['product'].strip().lower(),
            row['version'].strip(), row['platform'].strip().lower(),
        )
        if context in contexts:
            raise ValueError('duplicate supplier assessment context in file')
        contexts.add(context)
    return rows


def import_payload(payload, db):
    rows = validate(payload)
    for row in rows:
        cve_id = row["cve_id"].upper()
        if not db.get(Vulnerability, cve_id):
            raise ValueError(f"unknown CVE: {cve_id}")
        context = dict(
            cve_id=cve_id, vendor=row['vendor'].strip().lower(), product=row["product"].strip().lower(),
            version=row["version"].strip(), platform=row['platform'].strip().lower(),
        )
        existing = db.query(SupplierAssessment).filter_by(**context).one_or_none()
        if existing is None:
            existing = SupplierAssessment(**context, source=row["source"].strip(), status=row["status"], rationale=row["rationale"].strip(), source_url=(row.get("source_url") or "").strip() or None)
            db.add(existing)
        else:
            if existing.source != row['source'].strip():
                raise ValueError('conflicting supplier assessment source for package context')
            existing.status = row["status"]
            existing.rationale = row["rationale"].strip()
            existing.source_url = (row.get("source_url") or "").strip() or None
    db.flush()
    return len(rows)
