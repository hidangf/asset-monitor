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
    SupplierAssessment,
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
PACKAGE_IDENTITIES = {
    'curl': ('haxx', 'curl'),
    'libcurl4': ('haxx', 'curl'),
    'libcurl': ('haxx', 'curl'),
    'openssl': ('openssl', 'openssl'),
    'libssl3': ('openssl', 'openssl'),
    'apache2': ('apache', 'http_server'),
    'httpd': ('apache', 'http_server'),
}


def vendor_key(value):
    n = norm(value)
    return VENDOR_ALIASES.get(n, n)


def normalized_identity(software):
    """Return a known package identity without changing raw inventory data."""
    if software.vendor.lower() not in ('unknown', ''):
        return software.vendor, software.product, None
    identity = PACKAGE_IDENTITIES.get(norm(software.product))
    if not identity:
        return software.vendor, software.product, None
    return identity[0], identity[1], f'Сопоставлено по имени пакета «{software.product}»'


def product_key(v):
    n = norm(v)
    return ALIASES.get(n, n)


def key(v):
    return (
        tuple(map(int, v.split(".")))
        if v and re.fullmatch(r"\d+(?:\.\d+){0,5}", v)
        else None
    )


def upstream_package_version(value):
    """Extract only an unambiguous Debian upstream version.

    Epochs and pre-release markers use package-manager ordering rules and must
    not be treated as an ordinary upstream release by this lightweight matcher.
    """
    match = re.fullmatch(
        r"(\d+(?:\.\d+){0,5})(?:-\d+(?:\+deb\d+u\d+)?)?", value or ''
    )
    return match.group(1) if match else None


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
    assessments = db.query(SupplierAssessment).all()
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
        normalized_vendor, normalized_product, identity_source = normalized_identity(s)
        rules = [
            r
            for r in all_rules
            if product_key(r.product) == product_key(normalized_product)
            and (
                vendor_key(r.vendor) == vendor_key(normalized_vendor)
                or (s.vendor.lower() in ('unknown', '') and not identity_source)
            )
        ]
        imported_ids = {r.cve_id for r in rules}
        rules.extend(
            v
            for v in db.query(Vulnerability)
            if v.cve_id not in imported_ids
            and product_key(v.product) == product_key(normalized_product)
            and (
                vendor_key(v.vendor) == vendor_key(normalized_vendor)
                or (s.vendor.lower() in ('unknown', '') and not identity_source)
            )
        )
        assessment_candidates = [
            a for a in assessments
            if a.product == s.product.strip().lower()
            and a.version == (s.version or '')
            and a.platform == s.asset.platform
            and a.platform != 'unknown'
            and s.asset.platform != 'unknown'
        ]
        assessment_rules = [
            a for a in assessment_candidates
            if s.vendor.lower() not in ('unknown', '')
            and vendor_key(a.vendor) == vendor_key(s.vendor)
        ]
        imported_ids.update(r.cve_id for r in rules)
        rules.extend(
            db.get(Vulnerability, a.cve_id)
            for a in assessment_candidates
            if a.cve_id not in imported_ids
        )
        for rule in rules:
            bounds = None
            v = db.get(Vulnerability, rule.cve_id)
            exact_assessment = next((a for a in assessment_rules if a.cve_id == v.cve_id), None)
            assessment_context_mismatch = next(
                (a for a in assessment_candidates if a.cve_id == v.cve_id), None
            )
            # Rules carry the canonical spelling; matching was done above with
            # aliases, so compare that canonical identity to its own bounds.
            canonical = SimpleNamespace(
                vendor=rule.vendor,
                product=rule.product,
                version=(
                    upstream_package_version(s.version) if identity_source else s.version
                ),
            )
            status, why, missing = check(canonical, rule)
            # A package-name mapping can safely exclude a CVE after its upper
            # version bound, but cannot by itself prove that an in-range
            # package is exposed or not backported.
            identity_unknown = s.vendor.lower() in ('unknown', '') and (
                not identity_source
                or canonical.version is None
                or status != 'not_affected'
            )
            decision_source = identity_source
            decision_url = None
            if exact_assessment:
                status = exact_assessment.status
                why = exact_assessment.rationale
                missing = ''
                decision_source = exact_assessment.source
                decision_url = exact_assessment.source_url
            if identity_unknown and not exact_assessment:
                status = 'insufficient_data'
                why = 'Найден кандидат по названию; производитель не подтверждён'
                missing = 'производитель и идентификация продукта'
                if not s.version or not key(s.version):
                    missing += ', поддерживаемый формат версии'
            if assessment_context_mismatch and not exact_assessment:
                status = 'insufficient_data'
                why = 'Вывод поставщика относится к пакету с другим или неизвестным происхождением'
                missing = 'подтверждённое происхождение пакета'
            if (
                not exact_assessment
                and isinstance(rule, Vulnerability)
                and not rule.version_start
                and not rule.version_end
                and status == 'confirmed'
            ):
                status, why, missing = (
                    'insufficient_data',
                    'В записи каталога не заданы границы версий',
                    'границы версий в источнике',
                )
            if isinstance(rule, CpeRule) and not exact_assessment:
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
            if status == 'confirmed' and not exact_assessment:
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
            if range_details and not exact_assessment:
                why += '; границы правила: ' + ', '.join(range_details)
            db.add(
                Finding(
                    asset_id=s.asset_id,
                    software_id=s.id,
                    cve_id=v.cve_id,
                    status=status,
                    priority=0,
                    threat=f"Потенциальная угроза нарушения {imp} при эксплуатации {v.cve_id}.",
                    rationale=(
                        why
                        if exact_assessment
                        else why + f"; правило: {getattr(rule, 'criteria', 'запись каталога')}"
                    ),
                    missing_data=missing,
                    decision_source=decision_source,
                    decision_url=decision_url,
                )
            )
    record(db, "analysis_run", findings=db.query(Finding).count())
    db.commit()
