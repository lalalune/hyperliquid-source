"""RE-010 #3924. Action check 0x2bdb920: committed partial probe results."""
import importlib.util
import json
from pathlib import Path
import unittest

HERE = Path(__file__).resolve().parents[1] / "research/work-items/RE-010-node115-action-check-2bdb920"
SPEC = importlib.util.spec_from_file_location("action_check_probe_115", HERE / "probe.py")
probe = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(probe)


class ActionCheckProbe(unittest.TestCase):
    def test_committed_results(self):
        probe.main([])

    def test_partial_not_identical(self):
        record = json.loads((HERE / "probe.json").read_text(encoding='utf-8'))
        body = bytes.fromhex((HERE / "rebuilt.hex").read_text(encoding='utf-8'))
        tbody, arms = probe.target()
        stats = probe.metrics(body, tbody)
        self.assertEqual(stats, record["probe"])
        self.assertFalse(stats["byte_identical"])
        self.assertEqual(stats["only_target"], {"jb L": 1})
        self.assertEqual(stats["only_rebuilt"], {"jae L": 1})
        self.assertEqual(len(arms), 92)
        self.assertEqual(len(set(arms)), 19)
        self.assertEqual(probe.d.digest((HERE / "main.rs").read_bytes()), record["main_rs_sha256"])

    def test_metric_sees_a_change(self):
        tbody, _ = probe.target()
        self.assertTrue(probe.metrics(tbody, tbody)["byte_identical"])
        damaged = bytearray(tbody)
        damaged[1] ^= 1
        self.assertFalse(probe.metrics(bytes(damaged), tbody)["byte_identical"])


if __name__ == "__main__":
    unittest.main()
