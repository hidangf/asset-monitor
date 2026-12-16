"""Import validated, locally prepared inventory data; no discovery is performed."""

import argparse, ipaddress, json
from datetime import datetime, timezone
from pathlib import Path
from .db import SessionLocal, initialize_database
from .models import Asset, Software, AssetConnection, AssetSecret, AuditRun, AuditSoftware, Finding
from .audit import record
from .analysis import analyze

REQUIRED_ASSET = {"name", "ip_address"}
REQUIRED_SOFTWARE = {"vendor", "product", "source"}


def parse_time(value, field):
    if not isinstance(value, str):
        raise ValueError(f'{field} must be an ISO timestamp')
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as exc:
        raise ValueError(f'{field} must be an ISO timestamp') from exc
    if parsed.tzinfo:
        parsed = parsed.astimezone(timezone.utc).replace(tzinfo=None)
    return parsed


def validate(data):
    if not isinstance(data, dict):
        raise ValueError('inventory JSON must be an object')
    assets = data.get("assets")
    if not isinstance(assets, list):
        raise ValueError("assets must be a list")
    seen = set()
    for item in assets:
        if not isinstance(item, dict) or not REQUIRED_ASSET <= item.keys():
            raise ValueError("asset requires name and ip_address")
        if not isinstance(item["name"], str) or not item["name"].strip():
            raise ValueError("asset name must be a non-empty string")
        try:
            ipaddress.ip_address(item["ip_address"])
        except ValueError:
            from urllib.parse import urlsplit

            address = item["ip_address"]
            parsed = urlsplit(address)
            if (
                parsed.scheme not in ('http', 'https') or not parsed.hostname
            ) and address != 'localhost':
                raise ValueError(
                    "asset ip_address must be a valid IP address or HTTP URL"
                )
        if item["ip_address"] in seen:
            raise ValueError("duplicate ip_address in import")
        seen.add(item["ip_address"])
        criticality = item.get("criticality", 3)
        if not isinstance(criticality, int) or not 1 <= criticality <= 5:
            raise ValueError("criticality must be an integer from 1 to 5")
        if item.get("exposure", "unknown") not in ("internal", "external", "unknown"):
            raise ValueError("exposure must be internal, external or unknown")
        if not isinstance(item.get('platform', 'unknown'), str) or not item.get('platform', 'unknown').strip():
            raise ValueError('platform must be a non-empty string')
        if not isinstance(item.get("software", []), list):
            raise ValueError("software must be a list")
        for sw in item.get("software", []):
            if not isinstance(sw, dict) or not REQUIRED_SOFTWARE <= sw.keys():
                raise ValueError("software requires vendor, product and source")
            if not all(
                isinstance(sw[x], str) and sw[x].strip() for x in REQUIRED_SOFTWARE
            ):
                raise ValueError("software fields must be non-empty strings")
            if 'observed_at' in sw:
                parse_time(sw['observed_at'], 'software observed_at')
        snapshots = item.get('inventory_snapshots', {})
        snapshot_times = item.get('inventory_snapshot_times', {})
        if not isinstance(snapshots, dict):
            raise ValueError('inventory_snapshots must be an object')
        if not isinstance(snapshot_times, dict) or any(
            method not in snapshots or method not in ('ssh', 'wmi', 'verified-import')
            or parse_time(value, 'inventory snapshot time') is None
            for method, value in snapshot_times.items()
        ):
            raise ValueError('invalid inventory snapshot times')
        for method, indices in snapshots.items():
            if (
                method not in ('ssh', 'wmi', 'verified-import')
                or not isinstance(indices, list)
                or any(
                    type(i) is not int
                    or i < 0
                    or i >= len(item.get('software', []))
                    or item['software'][i]['source'] != method
                    for i in indices
                )
                or len(indices) != len(set(indices))
            ):
                raise ValueError('invalid inventory snapshot')
    return assets


def load_payload(data, db, commit=True, return_summary=False):
    assets = validate(data)
    count = 0
    summary = {
        'assets_created': 0,
        'assets_updated': 0,
        'software_created': 0,
        'software_updated': 0,
    }
    for item in assets:
        asset = db.query(Asset).filter_by(ip_address=item["ip_address"]).one_or_none()
        if asset is None:
            asset = Asset(
                name=item["name"],
                ip_address=item["ip_address"],
                os_type=item.get("os_type", "unknown"),
                purpose=item.get("purpose", "unspecified"),
                criticality=int(item.get("criticality", 3)),
                exposure=item.get("exposure", "unknown"),
                platform=item.get("platform", "unknown").strip().lower(),
            )
            db.add(asset)
            db.flush()
            summary['assets_created'] += 1
        else:
            summary['assets_updated'] += 1
            asset.name = item["name"]
            asset.os_type = item.get("os_type", "unknown")
            asset.purpose = item.get("purpose", "unspecified")
            asset.criticality = int(item.get("criticality", 3))
            asset.exposure = item.get("exposure", "unknown")
            if 'platform' in item:
                asset.platform = item['platform'].strip().lower()
        if item.get('connection_type') in ('ssh', 'wmi', 'rdp', 'web'):
            connection = db.get(AssetConnection, asset.id)
            previous_type = connection.connection_type if connection else None
            previous_username = connection.username if connection else None
            if connection is None:
                connection = AssetConnection(asset_id=asset.id)
                db.add(connection)
            connection.connection_type = item['connection_type']
            connection.username = item.get('username')
            imported_fingerprint = item.get('ssh_host_fingerprint')
            if imported_fingerprint and not connection.ssh_host_fingerprint:
                connection.ssh_host_fingerprint = imported_fingerprint
            elif (
                imported_fingerprint
                and connection.ssh_host_fingerprint != imported_fingerprint
            ):
                raise ValueError('imported SSH fingerprint conflicts with the pinned server key')
            if previous_type and (
                previous_type != connection.connection_type
                or previous_username != connection.username
            ):
                secret = db.get(AssetSecret, asset.id)
                if secret:
                    db.delete(secret)
        imported = []
        for sw in item.get("software", []):
            vendor, product, version, source = (
                sw["vendor"].lower(),
                sw["product"].lower(),
                sw.get("version"),
                sw["source"],
            )
            existing = (
                db.query(Software)
                .filter_by(
                    asset_id=asset.id,
                    vendor=vendor,
                    product=product,
                    version=version,
                    source=source,
                )
                .one_or_none()
            )
            if existing:
                summary['software_updated'] += 1
                imported_observed_at = (
                    parse_time(sw['observed_at'], 'software observed_at')
                    if 'observed_at' in sw else datetime.utcnow()
                )
                if imported_observed_at > existing.observed_at:
                    existing.observed_at = imported_observed_at
                existing.confidence = sw.get("confidence", "observed")
            else:
                summary['software_created'] += 1
                existing = Software(
                    asset_id=asset.id,
                    vendor=vendor,
                    product=product,
                    version=version,
                    source=source,
                    confidence=sw.get("confidence", "observed"),
                )
                db.add(existing)
                db.flush()
                if 'observed_at' in sw:
                    existing.observed_at = parse_time(
                        sw['observed_at'], 'software observed_at'
                    )
            imported.append(existing)
            count += 1
        for method, indices in item.get('inventory_snapshots', {}).items():
            audit = AuditRun(
                asset_id=asset.id,
                method=method,
                status='success',
                details=json.dumps(
                    {
                        'inventory_snapshot': True,
                        'note': 'Снимок восстановлен из файла импорта',
                    },
                    ensure_ascii=False,
                ),
                created_at=(
                    parse_time(
                        item.get('inventory_snapshot_times', {}).get(method),
                        'inventory snapshot time',
                    )
                    if method in item.get('inventory_snapshot_times', {})
                    else datetime.utcnow()
                ),
            )
            db.add(audit)
            db.flush()
            for software_id in {imported[i].id for i in indices}:
                db.add(AuditSoftware(audit_id=audit.id, software_id=software_id))
    summary['software_observations'] = count
    record(db, "inventory_import", assets=len(assets), **summary)
    if commit:
        db.commit()
    return summary if return_summary else count


def load(path, db):
    return load_payload(json.loads(Path(path).read_text(encoding="utf-8")), db)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("file")
    a = p.parse_args()
    initialize_database()
    db = SessionLocal()
    count = load(a.file, db)
    analyze(db)
    print(f"Imported {count} software observations; recalculated {db.query(Finding).count()} findings")
