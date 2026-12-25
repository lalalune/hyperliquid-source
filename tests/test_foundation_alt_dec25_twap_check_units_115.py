"Offline checks of RE-001-node115-alt-dec25-twap-check-units."
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-alt-dec25-twap-check-units"
spec = importlib.util.spec_from_file_location("alt_dec25_twap_units", PACKET / "verify.py")
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)


class AltDec25TwapCheckUnits(unittest.TestCase):
    def setUp(self):
        self.target = verify.Target((ROOT / verify.PLAN["target"]).read_bytes())
        self.bodies = (PACKET / "bodies.bin").read_bytes()
        self.document = json.loads((PACKET / "records.json").read_bytes())

    def test_replay_and_controls(self):
        verify.check(self.target, self.bodies, self.document)
        records = self.document["records"]
        self.assertEqual(sum(r["end"] - r["start"] for r in records), 12644)
        self.assertEqual(sum(r["raw_equal_bytes"] for r in records), 12237)
        self.assertEqual(sum(verify.controls(self.target, self.bodies, self.document).values()), 12373)

    def test_layouts_differ_only_in_the_exchange_loads(self):
        narrow, wide = self.target.body(0x5A18B30), self.target.body(0x5A197E0)
        fields = next(r for r in self.document["records"] if r["start"] == 0x5A18B30)["relocations"]
        a, b = verify.masked(narrow, fields), verify.masked(wide, fields)
        words = {i // 4 * 4 for i in range(len(a)) if a[i] != b[i]}
        self.assertLessEqual(len(words), 4)
        self.assertIn(bytes.fromhex("c8070000"), a)
        self.assertIn(bytes.fromhex("38130000"), b)

    def test_shard(self):
        windows = json.loads((ROOT / verify.SHARD).read_text())["windows"]
        self.assertEqual([(w["start"], w["end"], w["source"]["body_sha256"]) for w in windows],
                         [(r["start"], r["end"], r["source_body_sha256"]) for r in self.document["records"]])

    def test_no_registry_dependency(self):
        self.assertNotIn("registry+", (PACKET / "harness/Cargo.lock").read_text())


if __name__ == "__main__":
    unittest.main()
