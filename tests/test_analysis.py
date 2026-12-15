import asyncio, json, os, tempfile, unittest
from starlette.requests import Request

fd, path = tempfile.mkstemp()
os.close(fd)
os.environ["ASSET_MONITOR_DB"] = "sqlite:///" + path
from app.db import Base, engine, SessionLocal
from app.models import (
    Asset,
    Software,
    Vulnerability,
    Finding,
    CpeRule,
    AuditEvent,
    AuditRun,
    AssetConnection,
    AssetSecret,
    WebObservation,
    AuditSoftware,
    CveConfiguration,
    Evidence,
)
from app.analysis import analyze
from app.nvd_import import import_file, import_payload
from app.web_safe import origin
from app.inventory_import import load_payload
from app.secrets_store import encrypt, decrypt
from app.analysis import compare
from app.collect import (
    collect_wmi,
    collect_ssh,
    ssh_host_fingerprint,
    PinnedHostKeyPolicy,
)
from app.curated_catalog import seed
from unittest.mock import AsyncMock, patch, Mock
from app.main import (
    add_asset,
    add_software,
    app,
    analysis_report,
    home,
    printable_report,
    delete_asset,
    asset_analyze,
    catalog_export,
    asset_export,
    import_supplier_assessment_file,
    update_credentials,
    batch_audit,
    allowed_request,
)
from app.system_view import present


class AnalysisTests(unittest.TestCase):
    def setUp(self):
        Base.metadata.drop_all(engine)
        Base.metadata.create_all(engine)
        self.db = SessionLocal()
        a = Asset(
            name="web", ip_address="192.0.2.10", criticality=5, exposure="external"
        )
        self.db.add(a)
        self.db.flush()
        self.db.add_all(
            [
                Software(
                    asset_id=a.id,
                    vendor="acme",
                    product="portal",
                    version="1.2.0",
                    source="synthetic",
                ),
                Software(
                    asset_id=a.id,
                    vendor="acme",
                    product="agent",
                    version=None,
                    source="synthetic",
                ),
                Vulnerability(
                    cve_id="CVE-2026-0001",
                    vendor="acme",
                    product="portal",
                    version_start="1.0",
                    version_end="1.2.0",
                    end_inclusive=True,
                    cvss=9.0,
                    epss=0.6,
                    kev=True,
                    impact="CIA",
                    description="synthetic",
                    snapshot="test",
                ),
                Vulnerability(
                    cve_id="CVE-2026-0002",
                    vendor="acme",
                    product="agent",
                    cvss=5,
                    epss=0,
                    impact="A",
                    description="synthetic",
                    snapshot="test",
                ),
            ]
        )
        self.db.commit()

    def tearDown(self):
        self.db.close()

    def test_statuses_and_priority(self):
        analyze(self.db)
        got = {x.cve_id: x for x in self.db.query(Finding)}
        self.assertEqual(got["CVE-2026-0001"].status, "confirmed")
        self.assertEqual(got["CVE-2026-0001"].status, "confirmed")
        self.assertEqual(got["CVE-2026-0002"].status, "insufficient_data")

    def test_fixed_nvd_snapshot_import(self):
        import_file("data/nvd_sample.json", self.db)
        v = self.db.get(Vulnerability, "CVE-2026-0100")
        r = self.db.query(CpeRule).filter_by(cve_id=v.cve_id).one()
        self.assertEqual(
            (r.vendor, r.product, r.version_end), ("acme", "portal", "1.2.0")
        )

    def test_and_cpe_rule_stays_uncertain(self):
        self.db.add(
            CpeRule(
                cve_id="CVE-2026-0001",
                vendor="acme",
                product="portal",
                version_start="1.0",
                version_end="1.2.0",
                end_inclusive=True,
                node_operator="AND",
                criteria="synthetic-and",
            )
        )
        self.db.commit()
        analyze(self.db)
        f = self.db.query(Finding).filter_by(cve_id="CVE-2026-0001").one()
        self.assertEqual(f.status, "insufficient_data")
        self.assertIn("границ", f.missing_data)

    def test_http_origin_is_normalized(self):
        self.assertEqual(origin("https://Example.edu/path?q=1"), "https://example.edu")

    def test_invalid_inventory_is_rejected_before_write(self):
        with self.assertRaisesRegex(ValueError, "valid IP"):
            load_payload(
                {
                    "assets": [
                        {"name": "bad", "ip_address": "not-an-ip", "software": []}
                    ]
                },
                self.db,
            )
        self.assertEqual(self.db.query(Asset).count(), 1)

    def test_home_page_renders(self):
        request = Request(
            {
                "type": "http",
                "method": "GET",
                "path": "/",
                "query_string": b"",
                "headers": [],
                "app": app,
                "router": app.router,
                "scheme": "http",
                "server": ("127.0.0.1", 8000),
            }
        )
        response = home(request, self.db)
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Asset Monitor", response.body)

    def test_analysis_json_report(self):
        analyze(self.db)
        payload = json.loads(analysis_report(self.db).body)
        self.assertEqual(payload["report_format"], "asset-monitor-analysis-v2")
        self.assertEqual(len(payload["records"]), 2)
        self.assertIn("rationale", payload["records"][0])

    def test_repeat_inventory_import_updates_without_duplicate(self):
        payload = {
            "assets": [
                {
                    "name": "imported",
                    "ip_address": "192.0.2.99",
                    "software": [
                        {
                            "vendor": "acme",
                            "product": "tool",
                            "version": "1.0",
                            "source": "fixture",
                        }
                    ],
                }
            ]
        }
        load_payload(payload, self.db)
        load_payload(payload, self.db)
        self.assertEqual(self.db.query(Software).filter_by(product="tool").count(), 1)
        self.assertEqual(
            self.db.query(AuditEvent).filter_by(event_type="inventory_import").count(),
            2,
        )

    def test_manual_upserts_do_not_duplicate(self):
        add_asset(
            name="manual",
            ip_address="192.0.2.88",
            os_type="unknown",
            purpose="test",
            criticality=3,
            exposure="internal",
            db=self.db,
        )
        asset = self.db.query(Asset).filter_by(ip_address="192.0.2.88").one()
        add_software(
            asset_id=asset.id,
            vendor="acme",
            product="tool",
            version="1.0",
            source="manual",
            db=self.db,
        )
        add_software(
            asset_id=asset.id,
            vendor="acme",
            product="tool",
            version="1.0",
            source="manual",
            db=self.db,
        )
        self.assertEqual(
            self.db.query(Software).filter_by(asset_id=asset.id).count(), 1
        )

    @unittest.skipUnless(os.name == 'nt', 'Windows DPAPI')
    def test_password_encrypted_and_recoverable(self):
        secret = 'test-password-кириллица'
        cipher = encrypt(secret)
        self.assertNotIn(secret.encode(), cipher)
        self.assertEqual(decrypt(cipher), secret)

    def test_numeric_version_boundaries(self):
        self.assertEqual(compare('1.2', '1.2.0'), 0)
        self.assertEqual(compare('1.10', '1.2'), 1)
        self.assertIsNone(compare('1.2-rc1', '1.2'))
        self.assertIsNone(compare('8.4.0-1', '8.4.0'))

    def test_wmi_reads_structured_result_without_password_on_command_line(self):
        result = Mock(
            returncode=0,
            stdout=json.dumps(
                {
                    'system': {'cpu': 'synthetic'},
                    'packages': [
                        {'name': 'Example', 'version': '1.0', 'vendor': 'Acme'}
                    ],
                }
            ),
        )
        with patch('app.collect.subprocess.run', return_value=result) as run:
            data = collect_wmi('192.0.2.20', 'demo', 'secret')
        self.assertEqual(data['packages'][0]['vendor'], 'Acme')
        self.assertNotIn('secret', str(run.call_args.args[0]))
        self.assertIn(
            '[System.Security.SecureString]::new()',
            __import__('app.collect', fromlist=['WMI_SCRIPT']).WMI_SCRIPT,
        )

    def test_unknown_vendor_is_candidate_not_confirmation(self):
        self.db.add(
            Software(
                asset_id=1,
                vendor='unknown',
                product='portal',
                version='1.2.0',
                source='ssh',
            )
        )
        import_file('data/nvd_sample.json', self.db)
        analyze(self.db)
        f = (
            self.db.query(Finding)
            .join(Software)
            .filter(Software.vendor == 'unknown', Finding.cve_id == 'CVE-2026-0100')
            .one()
        )
        self.assertEqual(f.status, 'insufficient_data')

    def test_three_reports_render(self):
        analyze(self.db)
        request = Request(
            {
                'type': 'http',
                'method': 'GET',
                'path': '/',
                'query_string': b'',
                'headers': [],
                'app': app,
                'router': app.router,
                'scheme': 'http',
                'server': ('127.0.0.1', 8000),
            }
        )
        for kind in ('all', 'asset', 'critical'):
            response = printable_report(kind, request, asset_id=1, db=self.db)
            self.assertEqual(response.status_code, 200)
            self.assertIn(b'web', response.body)

    def test_nvd_exact_and_exclusive_version(self):
        def payload(match):
            return {
                'vulnerabilities': [
                    {
                        'cve': {
                            'id': 'CVE-2026-9999',
                            'configurations': [{'nodes': [{'cpeMatch': [match]}]}],
                        }
                    }
                ]
            }

        m = {'vulnerable': True, 'criteria': 'cpe:2.3:a:acme:portal:1.3:*:*:*:*:*:*:*'}
        import_payload(payload(m), self.db)
        analyze(self.db)
        f = self.db.query(Finding).filter_by(cve_id='CVE-2026-9999').one()
        self.assertEqual(f.status, 'not_affected')
        m['criteria'] = 'cpe:2.3:a:acme:portal:*:*:*:*:*:*:*:*'
        m['versionStartExcluding'] = '1.2.0'
        import_payload(payload(m), self.db)
        analyze(self.db)
        f = self.db.query(Finding).filter_by(cve_id='CVE-2026-9999').one()
        self.assertEqual(f.status, 'not_affected')

    def test_audit_updates_os_and_formats_units(self):
        self.db.add(AssetConnection(asset_id=1, connection_type='wmi'))
        self.db.commit()
        result = {
            'system': {
                'os': 'Microsoft Windows 11',
                'cpu': 'Test CPU',
                'memory_bytes': 16 * 1024**3,
                'disks': [
                    {'DeviceID': 'C:', 'Size': 100 * 1024**3, 'FreeSpace': 40 * 1024**3}
                ],
            },
            'packages': [],
        }
        with patch('app.main.collect_wmi', return_value=result):
            asset_analyze(1, password='', db=self.db)
        self.assertEqual(self.db.get(Asset, 1).os_type, 'windows')
        view = present(result)
        self.assertEqual(view['memory'], '16.00 ГиБ')
        self.assertEqual(view['disks'][0]['free'], '40.00 ГиБ')

    def test_delete_removes_only_selected_asset_data(self):
        self.db.add_all(
            [
                AssetConnection(asset_id=1, connection_type='wmi'),
                AssetSecret(asset_id=1, ciphertext=b'cipher'),
                AuditRun(asset_id=1, method='wmi', status='success', details='{}'),
                Asset(name='other', ip_address='192.0.2.11'),
            ]
        )
        self.db.commit()
        analyze(self.db)
        delete_asset(1, self.db)
        self.assertIsNone(self.db.get(Asset, 1))
        self.assertEqual(self.db.query(Software).filter_by(asset_id=1).count(), 0)
        self.assertEqual(self.db.query(Finding).filter_by(asset_id=1).count(), 0)
        self.assertIsNone(self.db.get(AssetSecret, 1))
        self.assertEqual(self.db.query(AuditRun).count(), 0)
        self.assertEqual(self.db.query(Asset).count(), 1)
        self.assertIsNotNone(self.db.get(Vulnerability, 'CVE-2026-0001'))

    def test_new_audit_excludes_old_versions_without_deleting_history(self):
        self.db.add(AssetConnection(asset_id=1, connection_type='wmi'))
        self.db.commit()
        old = {
            'system': {'os': 'Windows'},
            'inventory_complete': True,
            'packages': [{'name': 'portal', 'vendor': 'acme', 'version': '1.2.0'}],
        }
        new = {
            'system': {'os': 'Windows'},
            'inventory_complete': True,
            'packages': [{'name': 'portal', 'vendor': 'acme', 'version': '1.3.0'}],
        }
        with patch('app.main.collect_wmi', side_effect=[old, new]):
            asset_analyze(1, password='', db=self.db)
            asset_analyze(1, password='', db=self.db)
        self.assertEqual(self.db.query(Software).filter_by(source='wmi').count(), 2)
        self.assertEqual(
            self.db.query(Finding)
            .join(Software)
            .filter(Software.source == 'wmi', Software.version == '1.2.0')
            .count(),
            0,
        )
        self.assertEqual(
            self.db.query(Finding)
            .join(Software)
            .filter(Software.source == 'wmi', Software.version == '1.3.0')
            .one()
            .status,
            'not_affected',
        )

    def test_failed_collection_does_not_store_partial_packages(self):
        self.db.add(AssetConnection(asset_id=1, connection_type='wmi'))
        self.db.commit()
        result = {
            'system': {'os': 'Windows'},
            'inventory_complete': True,
            'packages': [{'name': 'one', 'version': '1.0'}, None],
        }
        with patch('app.main.collect_wmi', return_value=result):
            asset_analyze(1, password='', db=self.db)
        self.assertEqual(self.db.query(Software).filter_by(source='wmi').count(), 0)
        self.assertEqual(self.db.query(AuditRun).filter_by(status='failed').count(), 1)

    def test_curated_catalog_recognizes_unknown_curl_package(self):
        seed(self.db)
        self.db.add(
            Software(
                asset_id=1,
                vendor='unknown',
                product='curl',
                version='8.3.0',
                source='ssh',
            )
        )
        self.db.commit()
        analyze(self.db)
        f = self.db.query(Finding).filter_by(cve_id='CVE-2023-38545').one()
        self.assertEqual(f.status, 'insufficient_data')
        self.assertIn('производитель', f.missing_data)

    def test_asset_registry_has_batch_form(self):
        request = Request(
            {
                'type': 'http',
                'method': 'GET',
                'path': '/',
                'query_string': b'',
                'headers': [],
                'app': app,
                'router': app.router,
                'scheme': 'http',
                'server': ('127.0.0.1', 8000),
            }
        )
        body = home(request, self.db).body.decode()
        self.assertIn('action="/assets/batch-audit"', body)
        self.assertIn('name="asset_ids"', body)

    def test_audit_upgrade_requires_vendor_confirmation(self):
        seed(self.db)
        self.db.add(AssetConnection(asset_id=1, connection_type='ssh', username='test'))
        self.db.commit()
        with patch(
            'app.main.collect_ssh',
            side_effect=[
                {
                    'system': {},
                    'inventory_complete': True,
                    'packages': [{'name': 'curl', 'version': '8.3.0'}],
                },
                {
                    'system': {},
                    'inventory_complete': True,
                    'packages': [{'name': 'curl', 'version': '8.4.0'}],
                },
            ],
        ):
            asset_analyze(1, password='', db=self.db)
            self.assertEqual(
                self.db.query(Finding)
                .filter_by(cve_id='CVE-2023-38545', status='insufficient_data')
                .count(),
                1,
            )
            asset_analyze(1, password='', db=self.db)
            self.assertEqual(
                self.db.query(Finding)
                .filter_by(cve_id='CVE-2023-38545', status='not_affected')
                .count(),
                1,
            )
        catalog = json.loads(catalog_export(self.db).body)
        record = next(
            v for v in catalog['vulnerabilities'] if v['cve'] == 'CVE-2023-38545'
        )
        self.assertTrue(record['source'])
        self.assertIn('8.4.0', record['recommendation'])

    def test_curated_windows_product_and_linux_package_versions(self):
        seed(self.db)
        self.db.add_all(
            [
                Software(
                    asset_id=1,
                    vendor='The Apache Software Foundation',
                    product='Apache HTTP Server',
                    version='2.4.59',
                    source='wmi',
                ),
                Software(
                    asset_id=1,
                    vendor='unknown',
                    product='openssl',
                    version='3.0.7-1',
                    source='ssh',
                ),
            ]
        )
        self.db.commit()
        analyze(self.db)
        self.assertEqual(
            self.db.query(Finding).filter_by(cve_id='CVE-2024-38474').one().status,
            'confirmed',
        )
        self.assertEqual(
            self.db.query(Finding).filter_by(cve_id='CVE-2022-3602').one().status,
            'not_affected',
        )

    def test_imported_cpe_does_not_hide_unrelated_curated_cves(self):
        seed(self.db)
        self.db.add(
            Software(
                asset_id=1,
                vendor='unknown',
                product='curl',
                version='8.3.0',
                source='manual',
            )
        )
        self.db.add(
            Vulnerability(
                cve_id='CVE-2000-9999',
                vendor='haxx',
                product='curl',
                description='test',
                snapshot='test',
                cvss=5,
            )
        )
        self.db.add(
            CpeRule(
                cve_id='CVE-2000-9999', vendor='haxx', product='curl', criteria='test'
            )
        )
        self.db.commit()
        analyze(self.db)
        self.assertEqual(
            self.db.query(Finding).filter_by(cve_id='CVE-2023-38545').count(), 1
        )

    def test_export_import_preserves_latest_inventory(self):
        self.db.add(AssetConnection(asset_id=1, connection_type='wmi'))
        self.db.get(Asset, 1).platform = 'debian:13'
        self.db.commit()
        old = {
            'system': {},
            'inventory_complete': True,
            'packages': [{'name': 'portal', 'vendor': 'acme', 'version': '1.2.0'}],
        }
        new = {
            'system': {},
            'inventory_complete': True,
            'packages': [{'name': 'portal', 'vendor': 'acme', 'version': '1.3.0'}],
        }
        with patch('app.main.collect_wmi', side_effect=[old, new]):
            asset_analyze(1, password='', db=self.db)
            asset_analyze(1, password='', db=self.db)
        exported = json.loads(asset_export(1, self.db).body)
        self.assertEqual(exported['assets'][0]['platform'], 'debian:13')
        delete_asset(1, self.db)
        load_payload(exported, self.db)
        a = self.db.query(Asset).filter_by(ip_address='192.0.2.10').one()
        self.assertEqual(a.platform, 'debian:13')
        legacy = json.loads(json.dumps(exported))
        del legacy['assets'][0]['platform']
        load_payload(legacy, self.db)
        self.assertEqual(a.platform, 'debian:13')
        analyze(self.db, a.id)
        self.assertEqual(
            self.db.query(Finding)
            .join(Software)
            .filter(Software.source == 'wmi', Software.version == '1.2.0')
            .count(),
            0,
        )
        self.assertEqual(
            self.db.query(Finding)
            .join(Software)
            .filter(Software.source == 'wmi', Software.version == '1.3.0')
            .count(),
            1,
        )

    def test_export_import_preserves_ssh_fingerprint(self):
        fingerprint = 'SHA256:exportedPinnedServerKey'
        self.db.add(AssetConnection(
            asset_id=1, connection_type='ssh', username='lab',
            ssh_host_fingerprint=fingerprint,
        ))
        self.db.commit()
        exported = json.loads(asset_export(1, self.db).body)
        self.assertEqual(exported['assets'][0]['ssh_host_fingerprint'], fingerprint)
        load_payload(exported, self.db)
        self.assertEqual(self.db.get(AssetConnection, 1).ssh_host_fingerprint, fingerprint)
        legacy = json.loads(json.dumps(exported))
        del legacy['assets'][0]['ssh_host_fingerprint']
        load_payload(legacy, self.db)
        self.assertEqual(self.db.get(AssetConnection, 1).ssh_host_fingerprint, fingerprint)

    def test_changing_user_removes_old_secret(self):
        self.db.add_all(
            [
                AssetConnection(asset_id=1, connection_type='ssh', username='old'),
                AssetSecret(asset_id=1, ciphertext=b'old'),
            ]
        )
        self.db.commit()
        update_credentials(
            1, connection_type='ssh', username='new', password='', db=self.db
        )
        self.assertIsNone(self.db.get(AssetSecret, 1))

    def test_cross_origin_mutation_is_rejected(self):
        def request(origin):
            return Request(
                {
                    'type': 'http',
                    'method': 'POST',
                    'path': '/assets/1/delete',
                    'query_string': b'',
                    'headers': [(b'host', b'127.0.0.1:8001')]
                    + ([(b'origin', origin.encode())] if origin else []),
                    'scheme': 'http',
                    'server': ('127.0.0.1', 8001),
                }
            )

        self.assertTrue(allowed_request(request('http://127.0.0.1:8001')))
        self.assertFalse(allowed_request(request('https://attacker.example')))
        self.assertFalse(allowed_request(request(None)))

    def test_batch_continues_after_failure(self):
        self.db.add_all(
            [
                AssetConnection(asset_id=1, connection_type='wmi'),
                Asset(id=2, name='second', ip_address='192.0.2.11'),
                AssetConnection(asset_id=2, connection_type='wmi'),
            ]
        )
        self.db.commit()
        with patch(
            'app.main.asset_analyze', side_effect=[RuntimeError('test'), None]
        ) as audit:
            response = batch_audit([1, 2], self.db)
        self.assertEqual(audit.call_count, 2)
        self.assertIn('failed=', response.headers['location'])

    def test_batch_records_actionable_missing_connection(self):
        response = batch_audit([1], self.db)
        audit = self.db.query(AuditRun).filter_by(asset_id=1).one()
        self.assertEqual(audit.status, 'failed')
        self.assertIn('Подключение не настроено', audit.details)
        self.assertIn('failed=1', response.headers['location'])

    def test_ssh_output_without_complete_marker_is_rejected(self):
        import sys, types

        client = Mock()
        out = Mock()
        out.channel.recv.side_effect = [b'PKG\tcurl\t8.3.0\n', b'']
        out.channel.exit_status_ready.return_value = True
        out.channel.recv_exit_status.return_value = 0
        client.exec_command.return_value = (None, out, Mock())
        module = types.SimpleNamespace(
            SSHClient=Mock(return_value=client),
            RejectPolicy=Mock(),
            AutoAddPolicy=Mock(),
        )
        with patch.dict(sys.modules, {'paramiko': module}):
            with self.assertRaisesRegex(ValueError, 'не завершена'):
                collect_ssh('192.0.2.1', 'user', '', 'linux')

    def test_pinned_ssh_host_key_is_checked_without_known_hosts(self):
        key = Mock()
        key.asbytes.return_value = b'training-host-key'
        key.get_name.return_value = 'ssh-ed25519'
        fingerprint = ssh_host_fingerprint(key)
        self.assertTrue(fingerprint.startswith('SHA256:'))
        PinnedHostKeyPolicy(fingerprint).missing_host_key(Mock(), '192.0.2.1', key)
        other = Mock()
        other.asbytes.return_value = b'other-host-key'
        other.get_name.return_value = 'ssh-ed25519'
        with self.assertRaisesRegex(ValueError, 'не совпадает'):
            PinnedHostKeyPolicy(fingerprint).missing_host_key(
                Mock(), '192.0.2.1', other
            )

    def test_pinned_ssh_host_key_is_checked_after_known_host_connection(self):
        import sys, types

        expected = Mock()
        expected.asbytes.return_value = b'expected-host-key'
        actual = Mock()
        actual.asbytes.return_value = b'other-host-key'
        client = Mock()
        policy = {}
        client.set_missing_host_key_policy.side_effect = lambda value: policy.setdefault('value', value)
        client.connect.side_effect = lambda **kwargs: policy['value'].missing_host_key(
            client, kwargs['hostname'], actual
        )
        module = types.SimpleNamespace(
            SSHClient=Mock(return_value=client),
            RejectPolicy=Mock(),
            AutoAddPolicy=Mock(),
        )
        with patch.dict(sys.modules, {'paramiko': module}):
            with self.assertRaisesRegex(ValueError, 'не совпадает'):
                collect_ssh(
                    '192.0.2.1', 'user', '', 'linux', ssh_host_fingerprint(expected)
                )
        client.exec_command.assert_not_called()
        client.connect.assert_called_once()
        client.load_system_host_keys.assert_not_called()

    def test_supplier_import_recalculates_findings(self):
        file = Mock()
        with patch('app.main.upload_json', new=AsyncMock(return_value={})), \
             patch('app.main.import_supplier_assessments', return_value=1), \
             patch('app.main.analyze') as recalculate:
            response = asyncio.run(import_supplier_assessment_file(file, self.db))
        recalculate.assert_called_once_with(self.db)
        self.assertIn('/?page=imports&import_message=', response.headers['location'])

    def test_first_ssh_audit_pins_observed_server_key(self):
        self.db.add(AssetConnection(asset_id=1, connection_type='ssh', username='lab'))
        self.db.commit()
        result = {
            'system': {},
            'inventory_complete': True,
            'ssh_host_fingerprint': 'SHA256:trainingServerKey',
            'packages': [],
        }
        with patch('app.main.collect_ssh', return_value=result) as collect:
            asset_analyze(1, password='', db=self.db)
        self.assertEqual(collect.call_args.args[-1], None)
        self.assertEqual(
            self.db.get(AssetConnection, 1).ssh_host_fingerprint,
            'SHA256:trainingServerKey',
        )

    def test_nvd_preserves_nested_configuration_and_environment(self):
        tree = [
            {
                'operator': 'AND',
                'nodes': [
                    {
                        'operator': 'OR',
                        'cpeMatch': [
                            {
                                'vulnerable': True,
                                'criteria': 'cpe:2.3:a:acme:portal:*:*:*:*:*:*:*:*',
                            },
                            {
                                'vulnerable': False,
                                'criteria': 'cpe:2.3:o:acme:platform:*:*:*:*:*:*:*:*',
                            },
                        ],
                    }
                ],
            }
        ]
        import_payload(
            {
                'vulnerabilities': [
                    {'cve': {'id': 'CVE-2026-9876', 'configurations': tree}}
                ]
            },
            self.db,
        )
        self.assertEqual(
            json.loads(self.db.get(CveConfiguration, 'CVE-2026-9876').raw_json), tree
        )
        analyze(self.db)
        self.assertEqual(
            self.db.query(Finding).filter_by(cve_id='CVE-2026-9876').one().status,
            'confirmed',
        )

    def test_nvd_rejects_non_object_metrics(self):
        payload = {
            'vulnerabilities': [
                {
                    'cve': {
                        'id': 'CVE-2026-9998',
                        'configurations': [
                            {
                                'cpeMatch': [
                                    {
                                        'vulnerable': True,
                                        'criteria': 'cpe:2.3:a:acme:portal:*:*:*:*:*:*:*:*',
                                    }
                                ]
                            }
                        ],
                        'metrics': [],
                    }
                }
            ]
        }
        with self.assertRaisesRegex(ValueError, 'metrics'):
            import_payload(payload, self.db)

    def test_nvd_preserves_cvss_v2_and_rejects_invalid_score(self):
        def payload(cve_id, score):
            return {
                'vulnerabilities': [
                    {
                        'cve': {
                            'id': cve_id,
                            'configurations': [
                                {
                                    'cpeMatch': [
                                        {
                                            'vulnerable': True,
                                            'criteria': 'cpe:2.3:a:acme:portal:*:*:*:*:*:*:*:*',
                                        }
                                    ]
                                }
                            ],
                            'metrics': {
                                'cvssMetricV2': [{'cvssData': {'baseScore': score}}]
                            },
                        }
                    }
                ]
            }

        import_payload(payload('CVE-2026-9997', 9.3), self.db)
        self.assertEqual(self.db.get(Vulnerability, 'CVE-2026-9997').cvss, 9.3)
        evidence = self.db.get(Evidence, 'CVE-2026-9997')
        self.assertTrue(evidence.cvss_known)
        self.assertEqual(evidence.cvss_version, '2.0')
        catalog = json.loads(catalog_export(self.db).body)
        record = next(v for v in catalog['vulnerabilities'] if v['cve'] == 'CVE-2026-9997')
        self.assertEqual(record['cvss_version'], '2.0')
        with self.assertRaisesRegex(ValueError, '0 to 10'):
            import_payload(payload('CVE-2026-9996', 11), self.db)


if __name__ == "__main__":
    unittest.main()
