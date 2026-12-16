import unittest

from fastapi.testclient import TestClient

from app.main import app


class AnalysisNavigationTests(unittest.TestCase):
    def test_asset_page_preserves_return_to_analysis_anchor(self):
        client = TestClient(app, base_url='http://127.0.0.1')
        response = client.get('/assets/1?from=analysis&finding=42')

        if response.status_code == 404:
            self.skipTest('The local database has no asset for the UI navigation check')
        self.assertEqual(response.status_code, 200)
        self.assertIn('href="/?page=analysis#finding-42"', response.text)

    def test_non_numeric_finding_anchor_is_ignored(self):
        client = TestClient(app, base_url='http://127.0.0.1')
        response = client.get('/assets/1?from=analysis&finding=bad-value')

        if response.status_code == 404:
            self.skipTest('The local database has no asset for the UI navigation check')
        self.assertEqual(response.status_code, 200)
        self.assertIn('href="/?page=analysis"', response.text)
        self.assertNotIn('finding-bad-value', response.text)
