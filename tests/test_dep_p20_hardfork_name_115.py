import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i11389-p20-hardfork-name"
spec = importlib.util.spec_from_file_location("hardfork_name_p20", PACKET / "census.py")
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)


class P20HardforkNameTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = census.Image()
        cls.blob = (PACKET / "bodies.bin").read_bytes()
        cls.doc = json.loads((PACKET / "records.json").read_text())

    def test_population(self):
        self.assertEqual(census.check(self.image, self.blob, self.doc), (2, 80, 64, 5, 0))
        shard = json.loads((ROOT / census.SHARD).read_text())
        self.assertEqual(shard, census.windows(self.doc))
        self.assertEqual([w["start"] for w in shard["windows"]], [0x5BD4370])

    def test_boxed_is_evidence_only(self):
        registry = json.loads((ROOT / "research/byte-windows/dep-vendored-crates-01.json").read_text())
        row = next(w for w in registry["windows"] if w["id"] == "node115-w2-thinlto-5bd4390")
        self.assertEqual((row["start"], row["end"]), (0x5BD4390, 0x5BD43C0))
        self.assertIn("Hardfork>::boxed", row["label"])
        model = next(m for m in self.doc["models"] if census.TARGETS[0x5BD4390] in m["symbol"])
        self.assertEqual(model["body_sha256"], row["prior_candidate"]["source"]["body_sha256"])

    def test_boxed_returns_the_vtable_that_holds_name(self):
        code = self.image.read(0x5BD4390, 0x5BD43C0)
        disp = int.from_bytes(code[0x1A:0x1E], "little", signed=True)
        self.assertEqual(0x5BD43A7 + 7 + disp, 0x64BE690)

    def test_tamper_is_rejected(self):
        bad = bytearray(self.blob)
        bad[0] ^= 1
        with self.assertRaises(SystemExit):
            census.check(self.image, bytes(bad), self.doc)


if __name__ == "__main__":
    unittest.main()
