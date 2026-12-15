import json
import unittest
from pathlib import Path
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from app.db import Base
from app.models import Asset, Evidence, Finding, Software, Vulnerability
from app.analysis import analyze
from app.queue import ordered
from app.queue_experiment import run, run_case
from app.evidence_import import import_snapshot


class QueueTests(unittest.TestCase):
    def setUp(self):
        self.engine = create_engine('sqlite:///:memory:')
        Base.metadata.create_all(self.engine)
        self.db = sessionmaker(bind=self.engine)()

    def tearDown(self):
        self.db.close()
        self.engine.dispose()

    def test_fixed_experiments_match_expected(self):
        result = run()
        self.assertTrue(all(item['matches'] for item in result['results']))

    def test_missing_is_distinct_from_zero_and_status_does_not_demote(self):
        base = {
            'kev': False,
            'exposure': 'internal',
            'criticality': 3,
            'cvss': 0.0,
            'epss': None,
            'status': 'confirmed',
        }
        rows = [
            dict(base, name='unknown'),
            dict(base, name='zero', epss=0.0),
            dict(base, name='kev', kev=True, status='insufficient_data'),
            dict(base, name='negative', kev=True, status='not_affected'),
        ]
        self.assertEqual(
            [x['name'] for x in run_case(rows)], ['kev', 'zero', 'unknown']
        )

    def test_deterministic_equal_values(self):
        base = {
            'kev': None,
            'exposure': 'unknown',
            'criticality': 3,
            'cvss': None,
            'epss': None,
            'status': 'confirmed',
        }
        rows = [dict(base, name='A'), dict(base, name='B')]
        self.assertEqual(run_case(rows), run_case(rows))
        self.assertEqual([r['name'] for r in run_case(rows)], ['A', 'B'])

    def test_snapshot_import_preserves_other_factor_and_nulls(self):
        self.db.add(
            Vulnerability(
                cve_id='CVE-2099-1111',
                vendor='x',
                product='x',
                cvss=0,
                description='synthetic',
                snapshot='synthetic',
            )
        )
        self.db.commit()
        data = {
            'kev': {
                'source': 'synthetic',
                'date': '2026-12-01',
                'values': {'CVE-2099-1111': False},
            },
            'epss': {
                'source': 'synthetic',
                'date': '2026-12-02',
                'values': {'CVE-2099-1111': 0.0},
            },
        }
        import_snapshot(data, self.db)
        e = self.db.get(Evidence, 'CVE-2099-1111')
        self.assertIs(e.kev, False)
        self.assertEqual(e.epss, 0.0)
        import_snapshot(
            {'epss': {'source': 'synthetic', 'date': '2026-12-03', 'values': {}}},
            self.db,
        )
        self.db.refresh(e)
        self.assertIs(e.kev, False)
        self.assertIsNone(e.epss)
        with self.assertRaises(ValueError):
            import_snapshot(
                {
                    'kev': {
                        'source': 'synthetic',
                        'date': '2026-12-01',
                        'values': {'CVE-2099-1111': 'false'},
                    }
                },
                self.db,
            )
        self.assertIs(e.kev, False)

    def test_existing_database_keeps_data_when_evidence_table_added(self):
        self.db.add(
            Asset(
                name='old', ip_address='192.0.2.1', criticality=4, exposure='internal'
            )
        )
        self.db.commit()
        Evidence.__table__.drop(self.engine)
        Base.metadata.create_all(self.engine)
        self.assertEqual(self.db.query(Asset).one().name, 'old')
        self.assertEqual(self.db.query(Evidence).count(), 0)

    def test_analyze_one_preserves_other_asset_and_reorder_is_live(self):
        for i in (1, 2):
            asset = Asset(
                name=f'asset{i}',
                ip_address=f'192.0.2.{i}',
                criticality=i,
                exposure='internal',
            )
            self.db.add(asset)
            self.db.flush()
            self.db.add(
                Software(
                    asset_id=asset.id,
                    vendor='acme',
                    product='tool',
                    version='1.0',
                    source='manual',
                )
            )
        self.db.add(
            Vulnerability(
                cve_id='CVE-2099-1111',
                vendor='acme',
                product='tool',
                version_end='2.0',
                cvss=5,
                description='synthetic',
                snapshot='synthetic',
            )
        )
        self.db.commit()
        analyze(self.db)
        self.assertEqual(
            [x.asset.name for x in ordered(self.db)[0]], ['asset2', 'asset1']
        )
        a = self.db.query(Asset).filter_by(name='asset1').one()
        a.exposure = 'external'
        self.db.commit()
        self.assertEqual(
            [x.asset.name for x in ordered(self.db)[0]], ['asset1', 'asset2']
        )
        a.exposure = 'internal'
        a.criticality = 5
        self.db.commit()
        self.assertEqual(
            [x.asset.name for x in ordered(self.db)[0]], ['asset1', 'asset2']
        )
        analyze(self.db, a.id)
        self.assertEqual(self.db.query(Finding).count(), 2)
        self.assertEqual([x.asset.name for x in ordered(self.db, a.id)[0]], ['asset1'])

    def test_ui_and_reports_use_same_queue_and_preserve_missing_values(self):
        from starlette.requests import Request
        from app.main import app, home, analysis_report, report

        for i, kev, status in [
            (1, False, 'confirmed'),
            (2, True, 'insufficient_data'),
            (3, True, 'not_affected'),
        ]:
            cve = f'CVE-2099-{i:04d}'
            asset = Asset(
                name=f'asset{i}',
                ip_address=f'192.0.2.{i}',
                criticality=3,
                exposure='internal',
            )
            self.db.add(asset)
            self.db.flush()
            sw = Software(
                asset_id=asset.id,
                vendor='x',
                product='test',
                version='1',
                source='manual',
            )
            self.db.add_all(
                [
                    sw,
                    Vulnerability(
                        cve_id=cve,
                        vendor='x',
                        product='test',
                        cvss=0,
                        description='synthetic',
                        snapshot='synthetic',
                    ),
                ]
            )
            self.db.flush()
            self.db.add_all(
                [
                    Finding(
                        asset_id=asset.id,
                        software_id=sw.id,
                        cve_id=cve,
                        status=status,
                        priority=99,
                        threat='',
                        rationale='reason',
                        missing_data='',
                    ),
                    Evidence(
                        cve_id=cve,
                        cvss_known=False,
                        kev=kev,
                        kev_date='2026-12-01',
                        kev_source='synthetic',
                        epss=0.0 if i == 1 else None,
                        epss_date='2026-12-01' if i == 1 else None,
                        epss_source='synthetic' if i == 1 else None,
                    ),
                ]
            )
        self.db.commit()
        req = Request(
            {
                'type': 'http',
                'method': 'GET',
                'path': '/',
                'query_string': b'page=analysis',
                'headers': [],
                'app': app,
                'router': app.router,
                'scheme': 'http',
                'server': ('127.0.0.1', 8000),
            }
        )
        page = home(req, self.db).body.decode()
        payload = json.loads(analysis_report(self.db).body)
        records = payload['records']
        self.assertEqual(
            [x['cve']['id'] for x in records],
            ['CVE-2099-0002', 'CVE-2099-0001', 'CVE-2099-0003'],
        )
        self.assertLess(page.index('CVE-2099-0002'), page.index('CVE-2099-0001'))
        self.assertGreater(
            page.index('CVE-2099-0003'), page.index('Отрицательные результаты')
        )
        self.assertIsNone(records[0]['cve']['cvss'])
        self.assertIsNone(records[0]['cve']['epss'])
        self.assertEqual(records[1]['cve']['epss'], 0.0)
        self.assertNotIn('priority', records[0])
        self.assertNotIn('priority', report(self.db).body.decode())

    def test_missing_cvss_and_old_epss_snapshot(self):
        base = {
            'kev': False,
            'exposure': 'internal',
            'criticality': 3,
            'cvss': None,
            'epss': None,
            'status': 'confirmed',
        }
        rows = [dict(base, name='missing'), dict(base, name='zero', cvss=0.0)]
        self.assertEqual([x['name'] for x in run_case(rows)], ['zero', 'missing'])

    def test_legacy_values_are_preserved_but_not_treated_as_sourced(self):
        asset = Asset(
            name='legacy', ip_address='192.0.2.9', criticality=3, exposure='internal'
        )
        self.db.add(asset)
        self.db.flush()
        software = Software(
            asset_id=asset.id, vendor='x', product='x', version='1', source='manual'
        )
        vulnerability = Vulnerability(
            cve_id='CVE-2099-1112',
            vendor='x',
            product='x',
            cvss=0,
            kev=True,
            epss=0.8,
            description='old',
            snapshot='old',
        )
        self.db.add_all([software, vulnerability])
        self.db.flush()
        self.db.add(
            Finding(
                asset_id=asset.id,
                software_id=software.id,
                cve_id=vulnerability.cve_id,
                status='confirmed',
                priority=90,
                threat='',
                rationale='',
                missing_data='',
            )
        )
        self.db.commit()
        findings, details = ordered(self.db)
        d = details[findings[0].id]
        self.assertIsNone(d['kev'])
        self.assertIsNone(d['epss'])
        self.assertIsNone(d['cvss'])
        self.assertTrue(vulnerability.kev)
        self.assertEqual(vulnerability.epss, 0.8)
        self.assertEqual(findings[0].priority, 90)
