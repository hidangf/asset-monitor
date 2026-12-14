import json, re
from types import SimpleNamespace
from .models import (
    CpeRule,
    CpeBounds,
    Finding,
    Software,
    Vulnerability,
    AuditRun,
    AuditSoftware,
)
from .audit import record


def norm(v):
    return re.sub(r"[^a-z0-9]", "", v.lower())


ALIASES = {
    'curl': 'curl',
    'libcurl4': 'curl',
    'libcurl': 'curl',
    'apache2': 'httpserver',
    'httpd': 'httpserver',
    'apachehttpserver': 'httpserver',
    'openssl': 'openssl',
    'libssl3': 'openssl',
    'log4jcore': 'log4j',
    'log4j': 'log4j',
    'springframework': 'springframework',
}
VENDOR_ALIASES = {
    'apachesoftwarefoundation': 'apache',
    'theapachesoftwarefoundation': 'apache',
    'opensslsoftwarefoundation': 'openssl',
    'opensslproject': 'openssl',
    'curlproject': 'haxx',
}


def vendor_key(value):
    n = norm(value)
    return VENDOR_ALIASES.get(n, n)


def product_key(v):
    n = norm(v)
    return ALIASES.get(n, n)


def key(v):
    return (
        tuple(map(int, v.split(".")))
        if v and re.fullmatch(r"\d+(?:\.\d+){0,5}", v)
        else None
    )


def compare(a, b):
    a, b = key(a), key(b)
    if a is None or b is None:
        return None
    n = max(len(a), len(b))
    a = a + (0,) * (n - len(a))
    b = b + (0,) * (n - len(b))
    return (a > b) - (a < b)


def upstream_fixed(version, end):
    """Only a clearly newer upstream component proves a numeric fix boundary was reached."""
    if not version or not end:
        return False
    match = re.fullmatch(r'(\d+(?:\.\d+)+)([-+~])\d[^\s]*', version)
    if not match:
        return False
    order = compare(match.group(1), end)
    return order is not None and (order > 0 or order == 0 and match.group(2) != '~')


def check(s, v):
    if vendor_key(s.vendor) != vendor_key(v.vendor) or norm(s.product) != norm(
        v.product
    ):
        return "not_affected", "Product identity does not match", ""
    if not s.version:
        return (
            "insufficient_data",
            "Product matches but installed version is absent",
            "installed version",
        )
    if not key(s.version):
        return (
            "insufficient_data",
            "Unsupported installed-version format",
            "normalized version",
        )
    if v.version_start:
        c = compare(s.version, v.version_start)
        if c is None:
            return (
                'insufficient_data',
                'Формат границы версии не поддерживается',
                'версия',
            )
        if c < 0:
            return 'not_affected', 'Версия ниже диапазона', ''
    if v.version_end:
        c = compare(s.version, v.version_end)
        if c is None:
            return (
                'insufficient_data',
                'Формат границы версии не поддерживается',
                'версия',
            )
        if c > 0 or c == 0 and not v.end_inclusive:
            return 'not_affected', 'Версия вне диапазона', ''
    return "confirmed", "Vendor, product and version satisfy catalog range", ""


def analyze(db, asset_id=None):
    query = db.query(Finding)
    if asset_id is not None:
        query = query.filter_by(asset_id=asset_id)
    query.delete()
    software = db.query(Software)
    if asset_id is not None:
        software = software.filter_by(asset_id=asset_id)
    all_rules = db.query(CpeRule).all()
    latest_runs = {}
    for s in software:
        if s.source in ('ssh', 'wmi'):
            k = (s.asset_id, s.source)
            if k not in latest_runs:
                latest_runs[k] = (
                    db.query(AuditRun)
                    .filter_by(asset_id=s.asset_id, method=s.source, status='success')
                    .order_by(AuditRun.created_at.desc(), AuditRun.id.desc())
                    .first()
                )
            latest = latest_runs[k]
            if latest:
                try:
                    is_snapshot = (
                        json.loads(latest.details).get('inventory_snapshot') is True
                    )
                except (ValueError, TypeError, AttributeError):
                    is_snapshot = False
                if is_snapshot and not db.get(AuditSoftware, (latest.id, s.id)):
                    continue
        rules = [
            r
            for r in all_rules
            if product_key(r.product) == product_key(s.product)
            and (
                vendor_key(r.vendor) == vendor_key(s.vendor)
                or s.vendor.lower() in ('unknown', '')
            )
        ]
        imported_ids = {r.cve_id for r in rules}
        rules.extend(
            v
            for v in db.query(Vulnerability)
            if v.cve_id not in imported_ids
            and product_key(v.product) == product_key(s.product)
            and (
                vendor_key(v.vendor) == vendor_key(s.vendor)
                or s.vendor.lower() in ('unknown', '')
            )
        )
        for rule in rules:
            v = db.get(Vulnerability, rule.cve_id)
            if product_key(s.product) == product_key(rule.product) and (
                s.vendor.lower() in ('unknown', '')
                or norm(s.product) != norm(rule.product)
            ):
                status, why, missing = check(
                    SimpleNamespace(
                        vendor=rule.vendor, product=rule.product, version=s.version
                    ),
                    rule,
                )
                if status != 'not_affected':
                    status, why, missing = (
                        'insufficient_data',
                        'Найден похожий пакет; проверьте продукт, производителя и версию',
                        'идентификация продукта и версия',
                    )
            else:
                status, why, missing = check(s, rule)
            if (
                isinstance(rule, Vulnerability)
                and rule.snapshot == 'curated-2026-12'
                and status == 'insufficient_data'
                and upstream_fixed(s.version, rule.version_end)
            ):
                status, why, missing = (
                    'not_affected',
                    'Версия пакета достигла исправленной верхней границы',
                    '',
                )
            if getattr(rule, "node_operator", "OR") == "AND" and status == "confirmed":
                status, why, missing = (
                    "insufficient_data",
                    "A composite CPE AND condition requires evidence for associated components",
                    "associated component or configuration",
                )
            if isinstance(rule, CpeRule):
                bounds = db.get(CpeBounds, rule.id)
                if not bounds and status == 'confirmed':
                    status, why, missing = (
                        'insufficient_data',
                        'Не сохранены границы старой записи; повторно загрузите каталог',
                        'границы версий',
                    )
                if (
                    bounds
                    and status == 'confirmed'
                    and bounds.start_exclusive
                    and compare(s.version, rule.version_start) == 0
                ):
                    status, why, missing = (
                        'not_affected',
                        'Версия совпадает с исключённой нижней границей',
                        '',
                    )
                if bounds and bounds.exact_version and status == 'confirmed':
                    exact = compare(s.version, bounds.exact_version)
                    if exact is None:
                        status, why, missing = (
                            'insufficient_data',
                            'Точную версию нельзя сопоставить',
                            'версия',
                        )
                    elif exact != 0:
                        status, why, missing = (
                            'not_affected',
                            'Версия отличается от указанной в каталоге',
                            '',
                        )
            score = (
                v.cvss * 7
                + v.epss * 20
                + (15 if v.kev else 0)
                + s.asset.criticality * 3
                + (8 if s.asset.exposure == "external" else 0)
            )
            imp = {
                "C": "конфиденциальности",
                "I": "целостности",
                "A": "доступности",
                "CIA": "конфиденциальности, целостности и доступности",
            }.get(v.impact, "безопасности")
            if v.snapshot == 'curated-2026-12' and status == 'confirmed':
                status, why, missing = (
                    'insufficient_data',
                    'Версия в затронутом диапазоне; условия эксплуатации не проверены',
                    'конфигурация и наличие исправлений поставщика',
                )
            if isinstance(rule, CpeRule) and status == 'confirmed':
                status, why, missing = (
                    'insufficient_data',
                    'Совпадение продукта и версии найдено; дополнительные условия каталога не проверены',
                    'условия применимости',
                )
            db.add(
                Finding(
                    asset_id=s.asset_id,
                    software_id=s.id,
                    cve_id=v.cve_id,
                    status=status,
                    priority=max(
                        1,
                        min(100, round(score * (1 if status == "confirmed" else 0.45))),
                    ),
                    threat=f"Потенциальная угроза нарушения {imp} при эксплуатации {v.cve_id}.",
                    rationale=why
                    + f"; CPE rule: {getattr(rule, 'criteria', 'manual')}",
                    missing_data=missing,
                )
            )
    record(db, "analysis_run", findings=db.query(Finding).count())
    db.commit()
