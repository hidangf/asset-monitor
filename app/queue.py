from .models import Evidence, Finding

STATUS = {
    'confirmed': 'Обнаружено совпадение продукта и версии',
    'insufficient_data': 'Требуется уточнение данных для сопоставления',
    'not_affected': 'Проверенное условие применимости не выполняется',
}
ACTIONS = {
    'confirmed': 'Сверить источник и конфигурацию; формальное совпадение не доказывает эксплуатацию.',
    'insufficient_data': 'Уточнить недостающие данные и проверить условия у поставщика.',
    'not_affected': 'Учитывать отрицательный вывод только для проверенного условия.',
}


def cvss_value(vulnerability, evidence):
    value = vulnerability.cvss
    if (evidence and evidence.cvss_known is False) or (
        (not evidence or evidence.cvss_known is None) and value == 0
    ):
        return None
    return value


def describe(f, evidence, current_epss_date):
    e = evidence.get(f.cve_id)
    cvss = cvss_value(f.vulnerability, e)
    kev = e.kev if e else None
    epss = e.epss if e else None
    comparable = bool(e and epss is not None and e.epss_date == current_epss_date)
    return {
        'kev': kev,
        'kev_date': e.kev_date if e else None,
        'kev_source': e.kev_source if e else None,
        'exposure': (
            f.asset.exposure
            if f.asset.exposure in ('external', 'internal')
            else 'unknown'
        ),
        'criticality': f.asset.criticality,
        'cvss': cvss,
        'cvss_version': e.cvss_version if e else None,
        'epss': epss,
        'epss_date': e.epss_date if e else None,
        'epss_source': e.epss_source if e else None,
        'epss_comparable': comparable,
        'status_label': STATUS.get(f.status, f.status),
        'action': ACTIONS.get(f.status, 'Уточнить статус.'),
    }


def ordered(db, asset_id=None, include_negative=False):
    query = db.query(Finding)
    if asset_id is not None:
        query = query.filter_by(asset_id=asset_id)
    findings = query.all()
    evidence = {e.cve_id: e for e in db.query(Evidence).all()}
    dates = [
        e.epss_date for e in evidence.values() if e.epss is not None and e.epss_date
    ]
    current = max(dates, default=None)

    def sort_key(f):
        d = describe(f, evidence, current)
        kev_rank = {True: 0, False: 1, None: 2}[d['kev']]
        exposure_rank = {'external': 0, 'internal': 1, 'unknown': 2}[d['exposure']]
        cvss = d['cvss']
        epss = d['epss'] if d['epss_comparable'] else None
        return (
            kev_rank,
            exposure_rank,
            -(d['criticality'] or 0),
            cvss is None,
            -(cvss or 0),
            epss is None,
            -(epss or 0),
            f.asset_id,
            f.cve_id,
            f.software_id,
            f.id,
        )

    active = sorted((f for f in findings if f.status != 'not_affected'), key=sort_key)
    negative = sorted((f for f in findings if f.status == 'not_affected'), key=sort_key)
    rows = active + negative if include_negative else active
    details = {f.id: describe(f, evidence, current) for f in rows}
    return rows, details
