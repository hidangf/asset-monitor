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
        if s.source in ('ssh', 'wmi', 'verified-import'):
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
            identity_unknown = s.vendor.lower() in ('unknown', '')
            canonical = SimpleNamespace(
                vendor=rule.vendor, product=rule.product, version=s.version
            )
            status, why, missing = check(canonical, rule)
            if identity_unknown:
                status = 'insufficient_data'
                why = 'Найден кандидат по названию; производитель не подтверждён'
                missing = 'производитель и идентификация продукта'
                if not s.version or not key(s.version):
                    missing += ', поддерживаемый формат версии'
            if (
                isinstance(rule, Vulnerability)
                and not rule.version_start
                and not rule.version_end
                and status == 'confirmed'
            ):
                status, why, missing = (
                    'insufficient_data',
                    'В записи каталога не заданы границы версий',
                    'границы версий в источнике',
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
            imp = {
                "C": "конфиденциальности",
                "I": "целостности",
                "A": "доступности",
                "CI": "конфиденциальности и целостности",
                "CA": "конфиденциальности и доступности",
                "CIA": "конфиденциальности, целостности и доступности",
            }.get(v.impact, "безопасности")
            if status == 'confirmed':
                why = (
                    f'Совпали производитель {s.vendor}, продукт {s.product} '
                    f'и версия {s.version} с проверенным правилом каталога'
                )
                if isinstance(rule, CpeRule):
                    missing = (
                        'Дополнительные условия NVD и конфигурацию необходимо проверить'
                    )
                elif v.snapshot == 'curated-2026-12':
                    missing = (
                        v.conditions
                        or 'Конфигурацию и исправления поставщика необходимо проверить'
                    )
            range_details = []
            if rule.version_start:
                exclusive = (
                    isinstance(rule, CpeRule) and bounds and bounds.start_exclusive
                )
                range_details.append(
                    f"от {rule.version_start} {'исключительно' if exclusive else 'включительно'}"
                )
            if rule.version_end:
                range_details.append(
                    f"до {rule.version_end} {'включительно' if rule.end_inclusive else 'исключительно'}"
                )
            if isinstance(rule, CpeRule) and bounds and bounds.exact_version:
                range_details.append(f"точная версия {bounds.exact_version}")
            if range_details:
                why += '; границы правила: ' + ', '.join(range_details)
            db.add(
                Finding(
                    asset_id=s.asset_id,
                    software_id=s.id,
                    cve_id=v.cve_id,
                    status=status,
                    priority=0,
                    threat=f"Потенциальная угроза нарушения {imp} при эксплуатации {v.cve_id}.",
                    rationale=why
                    + f"; правило: {getattr(rule, 'criteria', 'запись каталога')}",
                    missing_data=missing,
                )
            )
    record(db, "analysis_run", findings=db.query(Finding).count())
    db.commit()
