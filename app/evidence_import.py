import json
from datetime import date
from pathlib import Path
from .models import Evidence, Vulnerability


def import_snapshot(data, db, return_summary=False):
    if not isinstance(data, dict) or not any(k in data for k in ('kev', 'epss')):
        raise ValueError('Ожидается объект со снимком kev и/или epss')
    prepared = {}
    summary = {'kev_values': 0, 'epss_values': 0}
    for kind in ('kev', 'epss'):
        if kind not in data:
            continue
        part = data[kind]
        if (
            not isinstance(part, dict)
            or not isinstance(part.get('source'), str)
            or not part['source'].strip()
        ):
            raise ValueError(f'{kind}: укажите источник')
        try:
            stamp = date.fromisoformat(part['date']).isoformat()
        except (KeyError, ValueError, TypeError):
            raise ValueError(f'{kind}: укажите дату YYYY-MM-DD')
        values = part.get('values')
        if not isinstance(values, dict):
            raise ValueError(f'{kind}: values должен быть объектом')
        for cve, value in values.items():
            if not isinstance(cve, str) or not db.get(Vulnerability, cve):
                raise ValueError(f'{kind}: неизвестная запись {cve}')
            if kind == 'kev' and type(value) is not bool:
                raise ValueError('kev: значение должно быть true или false')
            if kind == 'epss' and (
                type(value) not in (int, float) or not 0 <= value <= 1
            ):
                raise ValueError('epss: значение должно быть от 0 до 1')
        prepared[kind] = (stamp, part['source'].strip(), values)
        summary[kind + '_values'] = len(values)
    for kind, (stamp, source, values) in prepared.items():
        for e in db.query(Evidence).all():
            setattr(e, kind, None)
            setattr(e, kind + '_date', None)
            setattr(e, kind + '_source', None)
        for cve, value in values.items():
            e = db.get(Evidence, cve) or Evidence(cve_id=cve)
            setattr(e, kind, value)
            setattr(e, kind + '_date', stamp)
            setattr(e, kind + '_source', source)
            db.add(e)
            db.flush()
    db.commit()
    return summary if return_summary else None
