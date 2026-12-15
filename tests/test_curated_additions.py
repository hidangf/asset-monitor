import unittest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from app.analysis import analyze
from app.curated_catalog import seed
from app.db import Base
from app.inventory_import import load_payload
from app.models import Asset, Evidence, Finding, Remediation, Software, Vulnerability

CASES = [
    ('CVE-2023-38039', 'haxx', 'curl', '7.84.0', '8.2.1', '8.3.0', 'HTTP'),
    ('CVE-2023-46218', 'haxx', 'curl', '7.46.0', '8.4.0', '8.5.0', 'cookie'),
    ('CVE-2024-7264', 'haxx', 'curl', '7.32.0', '8.9.0', '8.9.1', 'TLS'),
    (
        'CVE-2022-31813',
        'apache',
        'http_server',
        '2.4.0',
        '2.4.53',
        '2.4.54',
        'mod_proxy',
    ),
]


class CuratedAdditionTests(unittest.TestCase):
    def setUp(self):
        self.engine = create_engine('sqlite:///:memory:')
        Base.metadata.create_all(self.engine)
        self.db = sessionmaker(bind=self.engine)()
        self.asset = Asset(
            name='lab', ip_address='192.0.2.1', criticality=3, exposure='internal'
        )
        self.db.add(self.asset)
        self.db.commit()
        seed(self.db)

    def tearDown(self):
        self.db.close()
        self.engine.dispose()

    def find(self, cve, vendor, product, version):
        self.db.query(Finding).delete()
        self.db.query(Software).delete()
        self.db.add(
            Software(
                asset_id=self.asset.id,
                vendor=vendor,
                product=product,
                version=version,
                source='fixture',
            )
        )
        self.db.commit()
        analyze(self.db)
        return self.db.query(Finding).filter_by(cve_id=cve).one()

    def test_version_boundaries_and_conditions(self):
        for cve, vendor, product, first, last, fixed, condition in CASES:
            with self.subTest(cve=cve):
                for version in (first, last):
                    result = self.find(cve, vendor, product, version)
                    self.assertEqual(result.status, 'confirmed')
                    self.assertIn(condition.lower(), result.missing_data.lower())
                self.assertEqual(
                    self.find(cve, vendor, product, fixed).status, 'not_affected'
                )
                below = {
                    'CVE-2023-38039': '7.83.0',
                    'CVE-2023-46218': '7.45.0',
                    'CVE-2024-7264': '7.31.0',
                    'CVE-2022-31813': '2.3.9',
                }
                self.assertEqual(
                    self.find(cve, vendor, product, below[cve]).status, 'not_affected'
                )
                remediation = self.db.get(Remediation, cve)
                self.assertTrue(remediation.source.startswith('https://'))
                self.assertIn(fixed, remediation.guidance)

    def test_unverified_vendor_and_package_versions_stay_uncertain(self):
        self.assertEqual(
            self.find('CVE-2023-38039', 'unknown', 'curl', '8.2.1').status,
            'insufficient_data',
        )
        self.assertEqual(
            self.find('CVE-2023-38039', 'haxx', 'curl', '8.2.1-1').status,
            'insufficient_data',
        )

    def test_repeated_seed_keeps_existing_user_values_and_evidence(self):
        record = self.db.get(Vulnerability, 'CVE-2023-38039')
        record.description = 'user data'
        self.db.add(
            Evidence(
                cve_id=record.cve_id, kev=True, kev_date='2026-12-15', kev_source='test'
            )
        )
        self.db.commit()
        seed(self.db)
        self.assertEqual(
            self.db.get(Vulnerability, record.cve_id).description, 'user data'
        )
        self.assertTrue(self.db.get(Evidence, record.cve_id).kev)
        self.assertEqual(
            self.db.query(Vulnerability).filter_by(cve_id=record.cve_id).count(), 1
        )

    def test_demonstration_fixture_finds_expected_cves(self):
        import json
        from pathlib import Path

        payload = json.loads(
            Path('data/catalog_demo.json').read_text(encoding='utf-8-sig')
        )
        load_payload(payload, self.db)
        analyze(self.db)
        results = {f.cve_id: f.status for f in self.db.query(Finding)}
        self.assertEqual(results['CVE-2023-38039'], 'confirmed')
        self.assertEqual(results['CVE-2022-31813'], 'confirmed')

    def test_curated_defaults_do_not_claim_kev_or_epss(self):
        from app.queue import describe

        result = self.find('CVE-2023-38039', 'haxx', 'curl', '8.2.1')
        details = describe(result, {}, None)
        self.assertIsNone(details['kev'])
        self.assertIsNone(details['epss'])
