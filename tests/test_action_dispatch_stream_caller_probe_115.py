"""RE-010 #3924. Stream router caller 0x27048a0: committed partial probe results."""
import importlib.util
import json
from pathlib import Path
import unittest

HERE = Path(__file__).resolve().parents[1] / "research/work-items/RE-010-node115-stream-router-caller"
SPEC = importlib.util.spec_from_file_location("stream_caller_probe_115", HERE / "probe.py")
probe = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(probe)


class StreamCallerProbe(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.record = json.loads((HERE / "probe.json").read_text(encoding='utf-8'))
        cls.body = bytes.fromhex((HERE / "rebuilt.hex").read_text(encoding='utf-8'))
        cls.target = probe.target_body()

    def test_committed_results(self):
        probe.main([])

    def test_target_and_probe_metrics(self):
        self.assertEqual(probe.d.digest(self.target), self.record["target_body_sha256"])
        stats = probe.metrics(self.body, self.target)
        self.assertEqual(stats, self.record["probe"])
        self.assertEqual((stats["bytes"], stats["target_bytes"]), (1475, 1455))
        self.assertNotEqual(self.body, self.target)

    def test_metric_sees_a_changed_instruction(self):
        damaged = bytearray(self.target)
        damaged[4] ^= 1
        self.assertGreater(probe.metrics(bytes(damaged), self.target)["unmatched"], 0)
        self.assertEqual(probe.metrics(self.target, self.target)["unmatched"], 0)

    def test_sources_bound(self):
        for name, digest in self.record["sources"].items():
            self.assertEqual(probe.d.digest((HERE / name).read_bytes()), digest, name)
        names = [v["name"] for v in json.loads((HERE / "variants.json").read_text(encoding='utf-8'))]
        self.assertEqual(names, [r["name"] for r in self.record["variants"]])


if __name__ == "__main__":
    unittest.main()
