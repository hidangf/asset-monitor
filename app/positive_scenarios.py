import json
import hashlib
from datetime import datetime, timezone
import os
import platform
import subprocess
import tempfile
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

DATA = Path('data/positive_scenarios.json')


def revision():
    try:
        return subprocess.run(
            ['git', 'rev-parse', 'HEAD'],
            cwd=DATA.parent.parent,
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return None


def run():
    fd, db_path = tempfile.mkstemp(suffix='.db')
    os.close(fd)
    os.environ['ASSET_MONITOR_DB'] = 'sqlite:///' + db_path.replace('\\', '/')
    from app.main import app
    from app.db import engine

    fixture = json.loads(DATA.read_text(encoding='utf-8-sig'))
    results = []
    ids = {}
    origin = {'origin': 'http://127.0.0.1:8000'}
    try:
        with TestClient(app, base_url='http://127.0.0.1:8000') as client:
            for case in fixture['cases']:
                if case['asset'] not in ids:
                    response = client.post(
                        '/assets/new',
                        headers=origin,
                        data={
                            'name': case['asset'],
                            'address': case['address'],
                            'os_type': 'linux',
                            'connection_type': 'ssh',
                            'username': 'simulated',
                            'criticality': 3,
                            'exposure': 'internal',
                        },
                        follow_redirects=False,
                    )
                    assert response.status_code == 303, response.text
                    ids[case['asset']] = int(
                        response.headers['location'].split('/')[-1]
                    )
                asset_id = ids[case['asset']]
                inventory = {
                    'assets': [
                        {
                            'name': case['asset'],
                            'ip_address': case['address'],
                            'os_type': 'linux',
                            'criticality': 3,
                            'exposure': 'internal',
                            'software': [
                                {
                                    'vendor': case['vendor'],
                                    'product': case['product'],
                                    'version': case['version'],
                                    'source': 'verified-import',
                                }
                            ],
                            'inventory_snapshots': {'verified-import': [0]},
                        }
                    ]
                }
                response = client.post(
                    '/imports/inventory',
                    headers=origin,
                    files={
                        'file': (
                            'inventory.json',
                            json.dumps(inventory).encode(),
                            'application/json',
                        )
                    },
                    follow_redirects=False,
                )
                assert response.status_code == 303, response.text
                assert (
                    client.post(
                        '/analyze', headers=origin, follow_redirects=False
                    ).status_code
                    == 303
                )
                records = client.get('/reports/analysis.json').json()['records']
                matches = [
                    r
                    for r in records
                    if r['asset']['id'] == asset_id and r['cve']['id'] == case['cve']
                ]
                assert len(matches) == 1, (case['id'], matches)
                row = matches[0]
                card = client.get(f'/assets/{asset_id}').text
                printable = client.get(f'/report/asset?asset_id={asset_id}').text
                csv = client.get('/reports/findings.csv').text
                assert row['applicability'] == case['expected'], (case['id'], row)
                assert (
                    case['cve'] in card
                    and case['cve'] in printable
                    and case['cve'] in csv
                )
                assert row['cve']['source'] and row['rationale'] and row['action']
                assert (
                    row['cve']['source'] in card
                    and row['cve']['source'] in printable
                    and row['cve']['source'] in csv
                )
                if case['expected'] == 'not_affected':
                    assert case['cve'] not in card.split('Отрицательные результаты')[0]
                results.append(
                    {
                        'scenario': case['id'],
                        'expected': case['expected'],
                        'actual': row['applicability'],
                        'reason': row['rationale'],
                        'missing_data': row['missing_data'],
                        'conditions': row['cve']['conditions'],
                        'source': row['cve']['source'],
                        'action': row['action'],
                        'card': True,
                        'print_report': True,
                        'csv_report': True,
                    }
                )
            target = ids['Missing-Lab']
            with patch(
                'app.main.collect_ssh',
                side_effect=ValueError('simulated connection failure'),
            ):
                response = client.post(
                    f'/assets/{target}/analyze', headers=origin, follow_redirects=False
                )
            assert response.status_code == 303
            card = client.get(f'/assets/{target}').text
            records = client.get('/reports/analysis.json').json()['records']
            preserved = [
                r
                for r in records
                if r['asset']['id'] == target and r['cve']['id'] == 'CVE-2023-38545'
            ]
            assert (
                'simulated connection failure' in card
                and len(preserved) == 1
                and preserved[0]['applicability'] == 'confirmed'
            )
            results.append(
                {
                    'scenario': 'connection_failure_simulated',
                    'error_visible': True,
                    'previous_result_preserved': True,
                }
            )
        return {
            'type': 'local HTTP integration with imported simulated inventory; no remote audit or package update',
            'executed_utc': datetime.now(timezone.utc).isoformat(),
            'fixture_sha256': hashlib.sha256(DATA.read_bytes()).hexdigest(),
            'base_commit': revision(),
            'python': platform.python_version(),
            'platform': platform.platform(),
            'results': results,
        }
    finally:
        engine.dispose()
        os.unlink(db_path)


if __name__ == '__main__':
    print(json.dumps(run(), ensure_ascii=False, indent=2))
