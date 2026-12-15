import hashlib
import json
import platform
import sys
from pathlib import Path
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from .db import Base
from .models import Asset, Evidence, Finding, Software, Vulnerability
from .queue import ordered

DATA = Path('data/queue_experiment.json')


def run_case(records, changes=None, include_negative=False):
    engine = create_engine('sqlite:///:memory:')
    Base.metadata.create_all(engine)
    with sessionmaker(bind=engine)() as db:
        for i, r in enumerate(records, 1):
            cve = f'CVE-2099-{i:04d}'
            asset = Asset(
                name=r['name'],
                ip_address=f'192.0.2.{i}',
                exposure=r['exposure'],
                criticality=r['criticality'],
            )
            db.add(asset)
            db.flush()
            sw = Software(
                asset_id=asset.id,
                vendor='synthetic',
                product='test',
                version='1.0',
                source='synthetic',
            )
            v = Vulnerability(
                cve_id=cve,
                vendor='synthetic',
                product='test',
                cvss=r['cvss'] if r['cvss'] is not None else 0,
                epss=0,
                kev=False,
                description='Учебная запись',
                snapshot='synthetic-queue',
            )
            db.add_all([sw, v])
            db.flush()
            db.add(
                Finding(
                    asset_id=asset.id,
                    software_id=sw.id,
                    cve_id=cve,
                    status=r['status'],
                    priority=0,
                    threat='',
                    rationale='Учебное условие',
                    missing_data='',
                )
            )
            db.add(
                Evidence(
                    cve_id=cve,
                    cvss_known=r['cvss'] is not None,
                    kev=r['kev'],
                    kev_date='2026-12-15' if r['kev'] is not None else None,
                    kev_source='synthetic' if r['kev'] is not None else None,
                    epss=r['epss'],
                    epss_date='2026-12-15' if r['epss'] is not None else None,
                    epss_source='synthetic' if r['epss'] is not None else None,
                )
            )
        db.commit()
        if changes:
            for name, updates in changes.items():
                asset = db.query(Asset).filter_by(name=name).one()
                for key, value in updates.items():
                    setattr(asset, key, value)
            db.commit()
        findings, details = ordered(db, include_negative=include_negative)
        return [
            {
                'name': f.asset.name,
                'status': f.status,
                'action': details[f.id]['action'],
            }
            for f in findings
        ]


def run():
    data = json.loads(DATA.read_text(encoding='utf8'))
    results = []
    for case in data['experiment1']:
        actual = run_case(case['records'])
        results.append(
            {
                'experiment': 1,
                'factor': case['factor'],
                'expected': case['expected'],
                'actual': actual,
            }
        )
    case = data['experiment2']
    excluded = [
        row
        for row in run_case(case['records'], include_negative=True)
        if row['status'] == 'not_affected'
    ]
    results.append(
        {
            'experiment': 2,
            'excluded': excluded,
            'expected': case['expected'],
            'actual': run_case(case['records']),
        }
    )
    case = data['experiment3']
    for label, changes, expected in [
        ('initial', {}, case['expected_initial']),
        ('B external', {'B': {'exposure': 'external'}}, case['expected_b_external']),
        (
            'both external',
            {'A': {'exposure': 'external'}, 'B': {'exposure': 'external'}},
            case['expected_both_external'],
        ),
    ]:
        results.append(
            {
                'experiment': 3,
                'step': label,
                'expected': expected,
                'actual': run_case(case['records'], changes),
            }
        )
    for result in results:
        result['matches'] = result['expected'] == [x['name'] for x in result['actual']]
    return {
        'fixture_sha256': hashlib.sha256(DATA.read_bytes()).hexdigest(),
        'python': sys.version.split()[0],
        'platform': platform.platform(),
        'results': results,
    }


if __name__ == '__main__':
    print(json.dumps(run(), ensure_ascii=False, indent=2))
