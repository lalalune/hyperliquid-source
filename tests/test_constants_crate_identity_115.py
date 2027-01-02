"""Offline checks for RE-015-node115-constants-crate-identity (#3909)."""

import copy
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-015-node115-constants-crate-identity"


def _verify():
    spec = importlib.util.spec_from_file_location("re015_crate_identity", PACKET / "verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@unittest.skipUnless((ROOT / "artifacts/node/115/hl-node").exists(), "node #115 binary required")
class ConstantsCrateIdentity115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v = _verify()
        cls.rec = json.loads((PACKET / "records.json").read_text(encoding='utf-8'))

    def rejected(self, change):
        rec = copy.deepcopy(self.rec)
        change(rec)
        with self.assertRaises(AssertionError):
            self.v.check_committed(rec)

    def test_crate_sources_reproduce_the_cgu(self):
        s = self.v.check_committed()
        self.assertEqual(s["positional_equal"], "40/40")
        self.assertEqual(s["intra_cgu_refs_consistent"], "85/85")
        self.assertEqual(s["identity"]["data_mismatches"], 0)

    def test_corrupted_records_are_rejected(self):
        self.rejected(lambda r: r["sources"].update({"src/aws_name.rs": "0" * 64}))
        self.rejected(lambda r: r["identity"].update(data_mismatches=29))
        self.rejected(lambda r: r["identity"].update(cgu_fdes_relocation_qualified="38/40"))
        self.rejected(lambda r: r["positional"]["rows"][7].update(equal=False))
        self.rejected(lambda r: r["positional"]["rows"].pop())
        for sibling in self.rec["siblings"]:
            self.rejected(lambda r: r["siblings"][sibling]["differing_keys"].append("x"))

    def test_rebuild_comparison_ignores_only_link_names(self):
        moved = copy.deepcopy(self.rec)
        moved["app_sha256"] = "0" * 64
        shift = lambda va: hex(int(va, 16) + 0x1000)
        for row in moved["rows"]:
            row["our_va"] = shift(row["our_va"])
        moved["positional"]["our_region"] = [shift(a) for a in moved["positional"]["our_region"]]
        for row in moved["positional"]["rows"]:
            row["our_va"] = shift(row["our_va"])
        self.assertEqual(self.v.portable(moved), self.v.portable(self.rec))
        moved["positional"]["rows"][3]["our_va"] = shift(moved["positional"]["rows"][3]["our_va"])
        self.assertNotEqual(self.v.portable(moved), self.v.portable(self.rec))

    def test_source_lines_match_the_panic_locations(self):
        """Line and column come from the node's Location records, not from the sources."""
        evidence = json.loads(
            (ROOT / "research/work-items/RE-015-global-constants-crate-115/evidence.json").read_text(encoding='utf-8'))
        expected = {("aws_name.rs", 213): "unimplemented!", ("aws_name.rs", 295): "unwrap",
                    ("static_config.rs", 24): "assert!", ("static_config.rs", 61): "panic!"}
        seen = set()
        for loc in evidence["panic_locations"]:
            name = loc["file"].rsplit("/", 1)[1]
            lines = (ROOT / "src/global-constants/src" / name).read_text(encoding='utf-8').splitlines()
            text = expected[name, loc["line"]]
            self.assertTrue(lines[loc["line"] - 1][loc["col"] - 1:].startswith(text), loc)
            seen.add((name, loc["line"]))
        self.assertEqual(seen, set(expected))

    def test_harness_links_the_library_and_hl_node_uses_serde_json(self):
        self.assertIn('path = "../../../../../src/global-constants", features = ["node-json"]',
                      (PACKET / "harness/app/Cargo.toml").read_text(encoding='utf-8'))
        self.assertFalse((PACKET / "harness/global_constants").exists())
        self.assertNotIn("registry+", (PACKET / "harness/Cargo.lock").read_text(encoding='utf-8'))
        self.assertIn('global-constants = { path = "../global-constants", features = ["node-json"] }',
                      (ROOT / "src/hl-node/Cargo.toml").read_text(encoding='utf-8'))


if __name__ == "__main__":
    unittest.main()
