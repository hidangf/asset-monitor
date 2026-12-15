import os
import json
import tempfile
import unittest

fd, path = tempfile.mkstemp()
os.close(fd)
os.environ['ASSET_MONITOR_DB'] = 'sqlite:///' + path

from app.analysis import analyze
from app.db import Base, SessionLocal, engine
from app.models import Asset, CpeBounds, CpeRule, Finding, Software, SupplierAssessment, Vulnerability
from app.supplier_assessment_import import import_payload


class SupplierAssessmentTests(unittest.TestCase):
    def setUp(self):
        Base.metadata.drop_all(engine)
        Base.metadata.create_all(engine)
        self.db = SessionLocal()
        self.db.add_all([
            Asset(name='linux', ip_address='192.0.2.9', platform='debian:13'),
            Vulnerability(cve_id='CVE-2022-3602', vendor='openssl', product='openssl',
                          version_start='3.0.0', version_end='3.0.7', cvss=7.5,
                          epss=0, impact='C', description='test', snapshot='test'),
        ])
        self.db.commit()

    def tearDown(self):
        self.db.close()

    def test_known_package_name_is_normalized_without_changing_inventory(self):
        self.db.add(Software(asset_id=1, vendor='unknown', product='openssl',
                             version='3.5.1', source='ssh'))
        self.db.commit()
        analyze(self.db)
        finding = self.db.query(Finding).one()
        self.assertEqual(finding.status, 'not_affected')
        self.assertIn('Сопоставлено по имени пакета', finding.decision_source)
        self.assertEqual(self.db.get(Software, 1).vendor, 'unknown')

    def test_exact_supplier_assessment_overrides_general_match(self):
        self.db.add(Software(asset_id=1, vendor='openssl', product='openssl',
                             version='3.0.1-1vendorfix', source='ssh'))
        self.db.commit()
        import_payload({
            'format': 'asset-monitor-supplier-assessments-v1',
            'assessments': [{
                'cve_id': 'CVE-2022-3602', 'vendor': 'openssl', 'product': 'openssl',
                'version': '3.0.1-1vendorfix', 'platform': 'debian:13', 'status': 'not_affected',
                'source': 'Vendor advisory', 'rationale': 'Patched by backport',
            }],
        }, self.db)
        analyze(self.db)
        finding = self.db.query(Finding).one()
        self.assertEqual(finding.status, 'not_affected')
        self.assertEqual(finding.decision_source, 'Vendor advisory')
        self.assertIn('Patched by backport', finding.rationale)

    def test_reports_preserve_supplier_decision_source(self):
        self.db.add(Software(asset_id=1, vendor='openssl', product='openssl', version='3.0.1-1', source='ssh'))
        self.db.commit()
        import_payload({'format': 'asset-monitor-supplier-assessments-v1', 'assessments': [{
            'cve_id': 'CVE-2022-3602', 'vendor': 'openssl', 'product': 'openssl', 'version': '3.0.1-1',
            'platform': 'debian:13', 'status': 'not_affected', 'source': 'Debian tracker',
            'source_url': 'https://example.invalid/advisory', 'rationale': 'Fixed by backport',
        }]}, self.db)
        analyze(self.db)
        from app.main import analysis_report, report
        payload = json.loads(analysis_report(self.db).body)
        self.assertEqual(payload['records'][0]['decision_source'], 'Debian tracker')
        self.assertEqual(payload['records'][0]['decision_url'], 'https://example.invalid/advisory')
        csv = report(self.db).body.decode('utf-8')
        self.assertIn('Debian tracker', csv)
        self.assertIn('https://example.invalid/advisory', csv)

    def test_supplier_assessment_does_not_cross_platforms(self):
        self.db.add(Asset(name='other', ip_address='192.0.2.10', platform='ubuntu:24.04'))
        self.db.add_all([
            Software(asset_id=1, vendor='openssl', product='openssl', version='3.0.1-1', source='ssh'),
            Software(asset_id=2, vendor='openssl', product='openssl', version='3.0.1-1', source='ssh'),
        ])
        self.db.commit()
        import_payload({'format': 'asset-monitor-supplier-assessments-v1', 'assessments': [{
            'cve_id': 'CVE-2022-3602', 'vendor': 'openssl', 'product': 'openssl', 'version': '3.0.1-1',
            'platform': 'debian:13', 'status': 'not_affected', 'source': 'Debian tracker',
            'rationale': 'Fixed by Debian backport',
        }]}, self.db)
        analyze(self.db)
        found = {f.asset_id: f for f in self.db.query(Finding)}
        self.assertEqual(found[1].status, 'not_affected')
        self.assertEqual(found[2].status, 'insufficient_data')

    def test_epoch_and_prerelease_do_not_become_negative(self):
        for version in ('1:3.0.2-1', '3.0.7~rc1'):
            self.db.query(Finding).delete()
            self.db.query(Software).delete()
            self.db.add(Software(asset_id=1, vendor='unknown', product='openssl', version=version, source='ssh'))
            self.db.commit()
            analyze(self.db)
            self.assertEqual(self.db.query(Finding).one().status, 'insufficient_data')

    def test_duplicate_context_is_rejected_before_write(self):
        entry = {
            'cve_id': 'CVE-2022-3602', 'vendor': 'openssl', 'product': 'openssl', 'version': '3.0.1-1',
            'platform': 'debian:13', 'status': 'not_affected', 'source': 'Debian tracker',
            'rationale': 'Fixed by backport',
        }
        with self.assertRaises(ValueError):
            import_payload({'format': 'asset-monitor-supplier-assessments-v1', 'assessments': [entry, entry]}, self.db)
        self.assertEqual(self.db.query(SupplierAssessment).count(), 0)

    def test_unknown_platform_is_rejected_and_cannot_match(self):
        entry = {
            'cve_id': 'CVE-2022-3602', 'vendor': 'openssl', 'product': 'openssl', 'version': '3.0.1-1',
            'platform': 'unknown', 'status': 'not_affected', 'source': 'Vendor',
            'rationale': 'Unsafe context',
        }
        with self.assertRaises(ValueError):
            import_payload({'format': 'asset-monitor-supplier-assessments-v1', 'assessments': [entry]}, self.db)

    def test_supplier_assessment_uses_exact_package_name_not_alias(self):
        self.db.add(Vulnerability(cve_id='CVE-2023-38545', vendor='haxx', product='curl',
                                  version_start='7.69.0', version_end='8.4.0', cvss=8.8,
                                  epss=0, impact='C', description='test', snapshot='test'))
        self.db.add(Software(asset_id=1, vendor='unknown', product='libcurl4', version='8.3.0', source='ssh'))
        self.db.commit()
        import_payload({'format': 'asset-monitor-supplier-assessments-v1', 'assessments': [{
            'cve_id': 'CVE-2023-38545', 'vendor': 'haxx', 'product': 'curl', 'version': '8.3.0',
            'platform': 'debian:13', 'status': 'not_affected', 'source': 'Vendor',
            'rationale': 'Only curl package',
        }]}, self.db)
        analyze(self.db)
        finding = self.db.query(Finding).filter_by(cve_id='CVE-2023-38545').one()
        self.assertEqual(finding.status, 'insufficient_data')
        self.assertNotEqual(finding.decision_source, 'Vendor')

    def test_cpe_rule_with_supplier_assessment_does_not_use_stale_bounds(self):
        rule = CpeRule(cve_id='CVE-2022-3602', vendor='openssl', product='openssl',
                       version_start='3.0.0', version_end='3.0.7', criteria='test')
        self.db.add(rule)
        self.db.flush()
        self.db.add(CpeBounds(rule_id=rule.id, start_exclusive=False))
        self.db.add(Software(asset_id=1, vendor='openssl', product='openssl', version='3.0.1-1', source='ssh'))
        self.db.commit()
        import_payload({'format': 'asset-monitor-supplier-assessments-v1', 'assessments': [{
            'cve_id': 'CVE-2022-3602', 'vendor': 'openssl', 'product': 'openssl', 'version': '3.0.1-1',
            'platform': 'debian:13', 'status': 'not_affected', 'source': 'Vendor',
            'rationale': 'Backport applied',
        }]}, self.db)
        analyze(self.db)
        finding = self.db.query(Finding).one()
        self.assertEqual(finding.status, 'not_affected')
        self.assertEqual(finding.rationale, 'Backport applied')

    def test_supplier_assessment_requires_matching_known_vendor(self):
        self.db.add(Software(asset_id=1, vendor='other-vendor', product='openssl',
                             version='3.0.1-1', source='ssh'))
        self.db.commit()
        import_payload({'format': 'asset-monitor-supplier-assessments-v1', 'assessments': [{
            'cve_id': 'CVE-2022-3602', 'vendor': 'openssl', 'product': 'openssl',
            'version': '3.0.1-1', 'platform': 'debian:13', 'status': 'not_affected',
            'source': 'OpenSSL advisory', 'rationale': 'Only applies to OpenSSL package',
        }]}, self.db)
        analyze(self.db)
        finding = self.db.query(Finding).one()
        self.assertEqual(finding.status, 'insufficient_data')
        self.assertNotEqual(finding.decision_source, 'OpenSSL advisory')


if __name__ == '__main__':
    unittest.main()
