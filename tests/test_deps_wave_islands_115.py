"""Static #115 LEA, location, slice and error-call controls for issue #3929."""
from collections import Counter
import json
from pathlib import Path
import runpy
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402

PACKET = ROOT / "research/work-items/RE-002-node115-deps-wave-islands"


class IslandTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.module = runpy.run_path(str(PACKET / "scan.py"))

    def test_replay_and_error_endpoints(self):
        actual = self.module["scan"]()
        encoded = json.dumps(actual, sort_keys=True, separators=(",", ":")) + "\n"
        self.assertEqual(encoded, (PACKET / "records.json").read_text())
        rows = [w for r in actual["ranges"] for w in r["rows"]]
        self.assertEqual((len(rows), sum(b - a for a, b, *_ in rows)), (3221, 7553967))
        self.assertEqual(sum(r["gaps"] for r in actual["ranges"]), 23228)
        self.assertEqual(sum(len(w[3]) for w in rows), 5331)
        self.assertTrue(all("/z_vendor/" in v[0] for v in actual["locations"].values()))
        self.assertEqual(sum(bool(w[4]) and bool(w[3]) for w in rows), 1278)
        self.assertEqual(sum(any(x[2] in ("hyperliquidChain", "signatureChainId")
                                 for x in w[4]) and bool(w[3]) for w in rows), 88)
        counts = Counter(t for w in rows for _, _, t in w[5])
        self.assertEqual(counts, {0x18bdb30: 509, 0x30466c0: 496, 0x2e322d0: 347, 0x46f3240: 343})
        registry = byte_progress.load_registry(ROOT)
        windows = {w["start"]: w for w in registry["windows"]}
        for target in counts:
            w = windows[target]
            self.assertEqual(w["dependency"], "vendored-crates")
            label = "rmp-serde" if target in (0x18bdb30, 0x30466c0) else "serde_json"
            self.assertTrue(w["label"].startswith(label))
            self.assertIn("6custom", w["label"])

    def test_stack_length_controls(self):
        decode = self.module["stack_len"]
        # Adjacent stores at 0x2018cce and 0x2018cd3.
        stores = bytes.fromhex("48 89 44 24 10 48 c7 44 24 18 10 00 00 00")
        self.assertEqual(decode(stores, 0), 16)
        self.assertIsNone(decode(stores, 1))
        self.assertIsNone(decode(stores[:-1], 0))
        self.assertIsNone(decode(stores[:9] + b"\x20" + stores[10:], 0))

    def test_length_and_call_controls(self):
        call = self.module["duplicate_call"]
        tail = bytes.fromhex("be 0d 00 00 00 e8 c9 9c 6a 00")
        self.assertEqual(call(0x27885f6, 7, tail), 0x2e322d0)
        self.assertIsNone(call(0x27885f6, 6, tail))
        self.assertIsNone(call(0x27885f6, 7, tail.replace(b"\x0d", b"\x0c")))
        self.assertIsNone(call(0x27885f6, 7, tail.replace(b"\xe8", b"\xe9")))
