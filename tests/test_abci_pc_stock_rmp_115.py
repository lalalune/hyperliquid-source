"""RE-009 Pc writers rebuilt with stock rmp-serde (issue 3923): result.json equals the committed pc-field-writers bodies."""
import copy
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-node115-abci-pc-stock-rmp"


class AbciPcStockRmpTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = runpy.run_path(str(PACKET / "check.py"))
        cls.doc = json.loads((PACKET / "result.json").read_bytes())

    def test_bodies_match_outside_relocations(self):
        self.assertEqual(self.m["verify"](), [("0x2bbb0b0", 403, 359, 0, True), ("0x2bbb250", 680, 636, 0, True)])
        self.assertEqual(self.doc["rmp_serde"], "1.3.0 unmodified")

    def test_tampering_is_rejected(self):
        path = PACKET / "result.json"
        original = path.read_bytes()
        edits = [lambda d: d["records"][0].update(raw_equal_bytes=358),
                 lambda d: d["records"][1].update(equals_pc_field_writers_body=False),
                 lambda d: d["records"][1]["relocations"].pop(),
                 lambda d: d["records"].pop()]
        try:
            for edit in edits:
                doc = copy.deepcopy(self.doc)
                edit(doc)
                path.write_text(json.dumps(doc, indent=1) + "\n", encoding='utf-8')
                with self.assertRaises(ValueError):
                    self.m["verify"]()
        finally:
            path.write_bytes(original)

    def test_build_uses_stock_rmp_serde(self):
        build = (PACKET / "build.sh").read_text(encoding='utf-8')
        self.assertIn("ff514bfd211e4cf9c7341fbface3735ceca4b7e46de9ff6df7ff92064d8eef83", build)
        self.assertNotIn("inline", build)
        cargo = (PACKET / "Cargo.toml").read_text(encoding='utf-8')
        self.assertIn("path = \"../../../src/node-runtime/vendor/rmp-serde-1.3.0\"", cargo)
        self.assertIn("path = \"types\"", cargo)
        log = (PACKET / "offline.log").read_text(encoding='utf-8')
        self.assertIn("is_none 0x2bbb0b0 403 raw_equal 351 non-relocation differences 8", log)
        self.assertIn("same-crate 0x2bbb250 680 raw_equal 630 non-relocation differences 6", log)
        self.assertIn("identical", log)


if __name__ == "__main__":
    unittest.main()
