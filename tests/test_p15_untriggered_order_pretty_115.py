"""Offline replay of the pretty-JSON UntriggeredOrder writers against node 115 (issue 11389)."""
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from registry_history import packet_row  # noqa: E402
PACKET = ROOT / "research/work-items/RE-004-p15-untriggered-order-pretty"
spec = importlib.util.spec_from_file_location("p15_untriggered_order_pretty", PACKET / "check.py")
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)
harness = check.harness


class UntriggeredOrderPretty(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = harness.Node()
        cls.records = json.loads((PACKET / "records.json").read_text())["records"]
        cls.data = (PACKET / "bodies.bin").read_bytes()
        shard = json.loads(check.SHARD.read_text())["windows"]
        cls.windows = [w for w in shard if w["id"].startswith(check.PREFIX)]

    def test_records_are_the_expected_copies(self):
        self.assertEqual({r["start"] for r in self.records}, set(check.EXPECTED))

    def test_bodies_equal_the_node_outside_relocations(self):
        for r in self.records:
            body = self.data[r["source_offset"]:r["source_offset"] + r["source_length"]]
            self.assertEqual(harness.sha(body), r["source_body_sha256"])
            native = self.node.body(r["start"])
            self.assertEqual(harness.sha(native), r["target_body_sha256"])
            result = harness.byte_progress.compare(body, native, r["relocations"])
            self.assertTrue(result["relocation_qualified"], hex(r["start"]))
            self.assertTrue(r["consistent"], hex(r["start"]))

    def test_a_changed_byte_is_detected(self):
        r = self.records[0]
        body = bytearray(self.data[r["source_offset"]:r["source_offset"] + r["source_length"]])
        masked = {f["offset"] + k for f in r["relocations"] for k in range(f.get("size", 4))}
        at = next(i for i in range(len(body)) if i not in masked)
        body[at] ^= 1
        result = harness.byte_progress.compare(bytes(body), self.node.body(r["start"]), r["relocations"])
        self.assertFalse(result["relocation_qualified"])

    def test_registered_windows_are_the_records(self):
        rows = [packet_row(self, w, PACKET.name) for w in self.windows]
        self.assertEqual(rows, check.windows(self.records))

    def test_evidence_digests_are_pinned(self):
        pinned = json.loads(check.INDEX.read_text())["evidence_sha256"]
        for name in ("bodies.bin", "records.json"):
            self.assertEqual(pinned[check.REL + "/" + name], harness.sha((PACKET / name).read_bytes()))


if __name__ == "__main__":
    unittest.main()
