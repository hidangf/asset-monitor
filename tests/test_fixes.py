import os, unittest
from unittest.mock import patch, MagicMock
from app.web_safe import check
from app.main import update_exposure, asset_create, home, app
from app.db import Base, engine, SessionLocal
from app.models import Asset, Software, Vulnerability, Finding
from app.analysis import analyze
from starlette.requests import Request


class FixTests(unittest.TestCase):
    def test_allowlist_is_enforced_before_network_for_all_callers(self):
        response = MagicMock()
        response.__enter__.return_value.status = 200
        response.__enter__.return_value.headers = {}
        response.__enter__.return_value.read.return_value = b''
        with patch.dict(
            os.environ,
            {
                'ASSET_MONITOR_ALLOW_HTTP_CHECK': '1',
                'ASSET_MONITOR_ALLOWED_ORIGINS': 'https://allowed.example',
            },
            clear=False,
        ), patch('app.web_safe.build_opener') as opener:
            opener.return_value.open.return_value = response
            self.assertEqual(check('https://allowed.example/path')['status_code'], 200)
            with self.assertRaises(PermissionError):
                check('https://denied.example/')
            self.assertEqual(opener.return_value.open.call_count, 1)
        with patch.dict(
            os.environ, {'ASSET_MONITOR_ALLOW_HTTP_CHECK': '0'}, clear=False
        ), patch('app.web_safe.build_opener') as opener:
            with self.assertRaises(PermissionError):
                check('https://allowed.example/')
            opener.assert_not_called()

    def test_exposure_creation_and_recalculation(self):
        Base.metadata.drop_all(engine)
        Base.metadata.create_all(engine)
        db = SessionLocal()
        try:
            asset_create(
                name='test',
                address='192.0.2.3',
                purpose='',
                os_type='unknown',
                criticality=3,
                exposure='external',
                connection_type='web',
                username='',
                password='',
                db=db,
            )
            asset = db.query(Asset).one()
            self.assertEqual(asset.exposure, 'external')
            db.add(
                Software(
                    asset_id=asset.id,
                    vendor='acme',
                    product='tool',
                    version='1.0',
                    source='manual',
                )
            )
            db.add(
                Vulnerability(
                    cve_id='CVE-2026-1111',
                    vendor='acme',
                    product='tool',
                    version_start='1.0',
                    version_end='2.0',
                    cvss=5,
                    epss=0,
                    impact='C',
                    description='test',
                    snapshot='test',
                )
            )
            db.commit()
            analyze(db)
            before = db.query(Finding).one().priority
            update_exposure(asset.id, 'internal', db)
            self.assertEqual(db.query(Finding).one().priority, before - 8)
            request = Request(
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
            page = home(request, db).body.decode()
            self.assertIn('Приоритет', page)
            self.assertIn('CVSS', page)
            self.assertIn('Статус', page)
        finally:
            db.close()
