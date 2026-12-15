import json
import unittest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from app.db import Base
from app.analysis import analyze
from app.curated_catalog import seed
from app.models import Asset, Finding, Software
from app.nvd_import import import_payload


class PositiveMatchTests(unittest.TestCase):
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

    def finding(self, vendor, product, version, cve='CVE-2023-38545'):
        self.db.query(Finding).delete()
        self.db.query(Software).delete()
        self.db.add(
            Software(
                asset_id=self.asset.id,
                vendor=vendor,
                product=product,
                version=version,
                source='manual',
            )
        )
        self.db.commit()
        analyze(self.db)
        return self.db.query(Finding).filter_by(cve_id=cve).one()

    def test_curated_curl_positive_and_fixed_boundary(self):
        f = self.finding('haxx', 'curl', '8.3.0')
        self.assertEqual(f.status, 'confirmed')
        self.assertIn('8.3.0', f.rationale)
        self.assertIn('8.4.0 исключительно', f.rationale)
        self.assertIn('SOCKS5', f.missing_data)
        self.assertEqual(self.finding('haxx', 'curl', '8.4.0').status, 'not_affected')

    def test_incomplete_or_package_version_is_not_confirmation_or_negative(self):
        for vendor, version in [
            ('unknown', '8.3.0'),
            ('unknown', '8.4.0'),
            ('haxx', None),
            ('haxx', '7.88.1-10+deb12u5'),
        ]:
            with self.subTest(vendor=vendor, version=version):
                self.assertEqual(
                    self.finding(vendor, 'curl', version).status,
                    'not_affected' if version == '8.4.0' else 'insufficient_data',
                )

    def test_curated_apache_conditions_do_not_block_product_match(self):
        f = self.finding('apache', 'http_server', '2.4.49', 'CVE-2021-41773')
        self.assertEqual(f.status, 'confirmed')
        self.assertIn('Alias', f.missing_data)
        self.assertEqual(
            self.finding('apache', 'http_server', '2.4.50', 'CVE-2021-41773').status,
            'not_affected',
        )

    def test_nvd_match_keeps_configuration_condition(self):
        item = {
            'vulnerabilities': [
                {
                    'cve': {
                        'id': 'CVE-2099-1111',
                        'configurations': [
                            {
                                'nodes': [
                                    {
                                        'operator': 'AND',
                                        'cpeMatch': [
                                            {
                                                'vulnerable': True,
                                                'criteria': 'cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*',
                                                'versionStartIncluding': '1.0',
                                                'versionEndExcluding': '2.0',
                                            }
                                        ],
                                    }
                                ]
                            }
                        ],
                    }
                }
            ]
        }
        import_payload(item, self.db)
        f = self.finding('acme', 'widget', '1.5', 'CVE-2099-1111')
        self.assertEqual(f.status, 'confirmed')
        self.assertIn('конфигурац', f.missing_data)
        self.assertEqual(
            self.finding('acme', 'widget', '2.0', 'CVE-2099-1111').status,
            'not_affected',
        )

    def test_verified_import_snapshot_replaces_only_that_source(self):
        from app.inventory_import import load_payload
        from app.main import asset_export

        def payload(vendor, version, source='verified-import'):
            return {
                'assets': [
                    {
                        'name': 'lab',
                        'ip_address': '192.0.2.1',
                        'software': [
                            {
                                'vendor': vendor,
                                'product': 'curl',
                                'version': version,
                                'source': source,
                            }
                        ],
                        'inventory_snapshots': {source: [0]},
                    }
                ]
            }

        load_payload(payload('unknown', '8.3.0', 'ssh'), self.db)
        load_payload(payload('haxx', '8.3.0'), self.db)
        load_payload(payload('haxx', '8.4.0'), self.db)
        analyze(self.db)
        found = self.db.query(Finding).filter_by(cve_id='CVE-2023-38545').all()
        by_source = {f.software.source: f.status for f in found}
        self.assertEqual(
            by_source, {'ssh': 'insufficient_data', 'verified-import': 'not_affected'}
        )
        exported = json.loads(asset_export(self.asset.id, self.db).body)
        self.assertIn('verified-import', exported['assets'][0]['inventory_snapshots'])

    def test_manual_catalog_without_version_bounds_is_uncertain(self):
        from app.models import Vulnerability

        self.db.add(
            Vulnerability(
                cve_id='CVE-2099-1112',
                vendor='acme',
                product='widget',
                cvss=5,
                description='synthetic',
                snapshot='manual',
            )
        )
        self.db.commit()
        self.assertEqual(
            self.finding('acme', 'widget', '1.0', 'CVE-2099-1112').status,
            'insufficient_data',
        )
