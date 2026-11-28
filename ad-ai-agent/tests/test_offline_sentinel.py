"""
Unit test suite for 100% Offline Real-Time AD Sentinel Engine.
"""
import unittest
import os
import shutil
import json
from engine.offline_sentinel import OfflineADSentinel


class TestOfflineADSentinel(unittest.TestCase):

    def setUp(self):
        base_dir = os.path.dirname(os.path.dirname(__file__))
        self.kb_path = os.path.join(base_dir, "samples", "mock_kb.json")
        self.telemetry_path = os.path.join(base_dir, "samples", "mock_telemetry.json")
        self.test_inc_dir = os.path.join(base_dir, "tests", "test_incidents")

        if os.path.exists(self.test_inc_dir):
            shutil.rmtree(self.test_inc_dir)

    def tearDown(self):
        if os.path.exists(self.test_inc_dir):
            shutil.rmtree(self.test_inc_dir)

    def test_offline_sentinel_cycle(self):
        sentinel = OfflineADSentinel(
            kb_path=self.kb_path,
            telemetry_path=self.telemetry_path,
            incidents_dir=self.test_inc_dir
        )
        incidents = sentinel.run_sentinel_cycle()

        self.assertGreater(len(incidents), 0, "Sentinel should detect incidents from mock telemetry.")
        self.assertTrue(os.path.exists(self.test_inc_dir), "Incidents directory should be created.")

        generated_files = os.listdir(self.test_inc_dir)
        self.assertGreater(len(generated_files), 0, "Incident Markdown files should be generated.")

        # Verify Markdown report content
        first_report = os.path.join(self.test_inc_dir, generated_files[0])
        with open(first_report, "r", encoding="utf-8") as f:
            content = f.read()

        self.assertIn("100% Offline Air-Gapped Engine", content)
        self.assertIn("Impact Radius", content)
        self.assertIn("PowerShell Remediation Script", content)
        self.assertIn("Rollback Script", content)

    def test_deduplication(self):
        sentinel = OfflineADSentinel(
            kb_path=self.kb_path,
            telemetry_path=self.telemetry_path,
            incidents_dir=self.test_inc_dir
        )
        # Cycle 1
        inc1 = sentinel.run_sentinel_cycle()
        # Cycle 2 immediately (within 300s window)
        inc2 = sentinel.run_sentinel_cycle()

        self.assertGreater(len(inc1), 0)
        self.assertEqual(len(inc2), 0, "Repeated incidents should be suppressed during sliding window.")


if __name__ == "__main__":
    unittest.main()
