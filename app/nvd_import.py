"""Import a fixed NVD 2.0 JSON snapshot; no network access is performed."""

import argparse, json
from pathlib import Path
from .db import SessionLocal, initialize_database
from .models import (
    CpeRule,
    CpeBounds,
    CveConfiguration,
    Vulnerability,
    Remediation,
    Evidence,
    Finding,
)
from .audit import record
from .analysis import analyze


def cpe_parts(criteria):
    p = criteria.split(":")
    return (p[3], p[4]) if len(p) >= 6 and p[:2] == ["cpe", "2.3"] else None


def matches(nodes, negated=False):
    if not isinstance(nodes, list):
        raise ValueError('NVD configurations must be a list')
    for node in nodes:
        if not isinstance(node, dict):
            raise ValueError('NVD configuration node must be an object')
        node_negated = negated or bool(node.get('negate'))
        cpe_matches = node.get('cpeMatch', [])
        if not isinstance(cpe_matches, list):
            raise ValueError('NVD cpeMatch must be a list')
        for m in cpe_matches:
            if not isinstance(m, dict):
                raise ValueError('NVD CPE match must be an object')
            if not isinstance(m.get('criteria'), str):
                raise ValueError('NVD CPE criteria must be a string')
            yield node.get("operator", "OR"), node_negated, m
        yield from matches(node.get("nodes", []), node_negated)


def import_payload(data, db, commit=True, return_summary=False):
    if not isinstance(data, dict):
        raise ValueError('NVD JSON must be an object')
    count = 0
    summary = {'cves_created': 0, 'cves_updated': 0, 'cpe_rules': 0}
    vulnerabilities = data.get('vulnerabilities', [])
    if not isinstance(vulnerabilities, list):
        raise ValueError('NVD vulnerabilities must be a list')
    for item in vulnerabilities:
        if not isinstance(item, dict) or not isinstance(item.get('cve'), dict):
            raise ValueError('NVD vulnerability must contain a CVE object')
        cve = item["cve"]
        raw = list(matches(cve.get("configurations", [])))
        valid = [
            (op, negate, m, cpe_parts(m.get("criteria", "")))
            for op, negate, m in raw
            if m.get("vulnerable") and cpe_parts(m.get("criteria", ""))
        ]
        if not valid:
            continue
        metrics = cve.get("metrics", {})
        if not isinstance(metrics, dict):
            raise ValueError('NVD metrics must be an object')
        metric_versions = (
            ("cvssMetricV40", "4.0"),
            ("cvssMetricV31", "3.1"),
            ("cvssMetricV30", "3.0"),
            ("cvssMetricV2", "2.0"),
        )
        for metric_name, _ in metric_versions:
            entries = metrics.get(metric_name)
            if entries is None:
                continue
            if (
                not isinstance(entries, list)
                or not entries
                or not isinstance(entries[0], dict)
                or not isinstance(entries[0].get("cvssData"), dict)
                or isinstance(entries[0]["cvssData"].get("baseScore"), bool)
                or not isinstance(entries[0]["cvssData"].get("baseScore"), (int, float))
                or not 0 <= entries[0]["cvssData"]["baseScore"] <= 10
            ):
                raise ValueError('NVD metric must contain a base score from 0 to 10')
        descriptions = cve.get('descriptions') or [{"value": "No description"}]
        if (
            not isinstance(descriptions, list)
            or not descriptions
            or not isinstance(descriptions[0], dict)
            or not isinstance(descriptions[0].get('value'), str)
        ):
            raise ValueError('NVD descriptions must contain a text value')
        selected_metric = next(
            ((name, version) for name, version in metric_versions if metrics.get(name)),
            None,
        )
        score = (
            float(metrics[selected_metric[0]][0]["cvssData"]["baseScore"])
            if selected_metric
            else 0.0
        )
        has_cvss = selected_metric is not None
        evidence = db.get(Evidence, cve["id"]) or Evidence(cve_id=cve["id"])
        evidence.cvss_known = has_cvss
        evidence.cvss_version = selected_metric[1] if selected_metric else None
        db.add(evidence)
        vendor, product = valid[0][3]
        if db.get(Vulnerability, cve['id']):
            summary['cves_updated'] += 1
        else:
            summary['cves_created'] += 1
        db.merge(
            Vulnerability(
                cve_id=cve["id"],
                vendor=vendor,
                product=product,
                cvss=score,
                epss=0,
                kev=False,
                impact="CIA",
                conditions="Правила CPE сохранены отдельно; проверьте дополнительные условия конфигурации и исправления поставщика.",
                description=descriptions[0]['value'],
                snapshot=data.get("timestamp", "fixed-nvd-snapshot"),
            )
        )
        db.merge(
            CveConfiguration(
                cve_id=cve['id'],
                raw_json=json.dumps(cve.get('configurations', []), ensure_ascii=False),
            )
        )
        if not db.get(Remediation, cve['id']):
            db.add(
                Remediation(
                    cve_id=cve['id'],
                    guidance='Проверьте бюллетень производителя и установите рекомендованное исправление. Если исправление недоступно, примените указанные производителем меры снижения риска.',
                    source='https://nvd.nist.gov/vuln/detail/' + cve['id'],
                )
            )
        old_ids = [x.id for x in db.query(CpeRule).filter_by(cve_id=cve['id'])]
        if old_ids:
            db.query(CpeBounds).filter(CpeBounds.rule_id.in_(old_ids)).delete(
                synchronize_session=False
            )
        db.query(CpeRule).filter_by(cve_id=cve['id']).delete()
        for op, negate, m, (vendor, product) in valid:
            rule = CpeRule(
                cve_id=cve['id'],
                vendor=vendor,
                product=product,
                version_start=m.get('versionStartIncluding')
                or m.get('versionStartExcluding'),
                version_end=m.get('versionEndIncluding')
                or m.get('versionEndExcluding'),
                end_inclusive=bool(m.get('versionEndIncluding')),
                node_operator='NEGATED' if negate else op,
                criteria=m['criteria'],
            )
            db.add(rule)
            db.flush()
            parts = m['criteria'].split(':')
            exact = parts[5] if len(parts) > 5 and parts[5] not in ('*', '-') else None
            db.add(
                CpeBounds(
                    rule_id=rule.id,
                    start_exclusive=bool(m.get('versionStartExcluding')),
                    exact_version=exact,
                )
            )
            count += 1
            summary['cpe_rules'] += 1
    record(
        db,
        "nvd_import",
        cpe_rules=count,
        snapshot=data.get("timestamp", "fixed-nvd-snapshot"),
    )
    if commit:
        db.commit()
    return summary if return_summary else count


def import_file(path, db):
    return import_payload(json.loads(Path(path).read_text(encoding="utf-8")), db)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("file")
    a = p.parse_args()
    initialize_database()
    db = SessionLocal()
    count = import_file(a.file, db)
    analyze(db)
    print(f"Imported {count} CPE rules; recalculated {db.query(Finding).count()} findings")
