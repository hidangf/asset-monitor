import os
import tempfile
import unittest

fd, path = tempfile.mkstemp()
os.close(fd)
os.environ['ASSET_MONITOR_DB'] = 'sqlite:///' + path

from app.analysis import analyze
from app.db import Base, SessionLocal, engine
from app.models import Asset, Finding, Software, Vulnerability
from app.supplier_assessment_import import import_payload


class SupplierAssessmentTests(unittest.TestCase):
    def setUp(self):
        Base.metadata.drop_all(engine)
        Base.metadata.create_all(engine)
        self.db = SessionLocal()
        self.db.add_all([
            Asset(name='linux', ip_address='192.0.2.9'),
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
        self.assertEqual(finding.status, 'insufficient_data')
        self.assertIn('Сопоставлено по имени пакета', finding.decision_source)
        self.assertEqual(self.db.get(Software, 1).vendor, 'unknown')

    def test_exact_supplier_assessment_overrides_general_match(self):
        self.db.add(Software(asset_id=1, vendor='unknown', product='openssl',
                             version='3.0.1-1vendorfix', source='ssh'))
        self.db.commit()
        import_payload({
            'format': 'asset-monitor-supplier-assessments-v1',
            'assessments': [{
                'cve_id': 'CVE-2022-3602', 'product': 'openssl',
                'version': '3.0.1-1vendorfix', 'status': 'not_affected',
                'source': 'Vendor advisory', 'rationale': 'Patched by backport',
            }],
        }, self.db)
        analyze(self.db)
        finding = self.db.query(Finding).one()
        self.assertEqual(finding.status, 'not_affected')
        self.assertEqual(finding.decision_source, 'Vendor advisory')
        self.assertIn('Patched by backport', finding.rationale)


if __name__ == '__main__':
    unittest.main()
