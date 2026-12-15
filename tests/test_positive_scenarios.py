import json
import os
import subprocess
import sys
import unittest


class PositiveScenariosIntegrationTest(unittest.TestCase):
    def test_http_scenarios_with_simulated_inventory(self):
        env = os.environ.copy()
        env['PYTHONUTF8'] = '1'
        result = subprocess.run(
            [sys.executable, '-m', 'app.positive_scenarios'],
            capture_output=True,
            text=True,
            encoding='utf8',
            env=env,
            timeout=60,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        data = json.loads(result.stdout)
        self.assertIn('simulated', data['type'])
        self.assertEqual(len(data['results']), 6)
        self.assertTrue(data['results'][-1]['previous_result_preserved'])
