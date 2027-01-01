"""Controls for the rematch of committed harnesses against node #115 (issue #11389)."""
import copy
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKETS = sorted(p for p in sorted((ROOT / "research/work-items").glob("RE-002-node115-harness-rematch-*")) if (p / "census.json").is_file())
sys.path.insert(0, str(PACKETS[0] / "rematch"))
import packet  # noqa: E402


class HarnessRematch(unittest.TestCase):
    def test_every_batch(self):
        seen = set()
        for path in PACKETS:
            with self.subTest(path.name):
                doc = json.loads((path / "census.json").read_bytes())
                total = packet.verify(path, doc)
                self.assertEqual(total["windows"], len(doc["records"]))
                starts = {r["start"] for r in doc["records"]}
                self.assertFalse(starts & seen, "one function in two batches")
                seen |= starts

    def test_changed_records_are_rejected(self):
        path = PACKETS[0]
        doc = json.loads((path / "census.json").read_bytes())
        doc["records"] = doc["records"][:6]
        for edit in (lambda r: r.update(end=r["end"] - 1), lambda r: r.update(source_offset=r["source_offset"] + 1),
                     lambda r: r["relocations"].pop(), lambda r: r["references"][0].__setitem__(2, 0x1000),
                     lambda r: r.update(raw_equal_bytes=r["raw_equal_bytes"] + 1), lambda r: r.update(target_body_sha256="0" * 64)):
            bad = copy.deepcopy(doc)
            edit(next(r for r in bad["records"] if r["relocations"] and r["references"][0][2]))
            with self.assertRaises(ValueError):
                packet.verify(path, bad)

    def test_owner_rules(self):
        import names
        for symbol, crate in (("_ZN4core3ptr52drop_in_place$LT$h2..error..Error$GT$17h0000000000000000E", "core"),
                              ("_ZN9rmp_serde6decode7any_num17h0000000000000000E", "rmp_serde"),
                              ("_ZN70_$LT$alloc..vec..Vec$LT$T$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17h0000000000000000E", "alloc"),
                              ("_ZN42_$LT$$RF$T$u20$as$u20$core..fmt..Debug$GT$3fmt17h0000000000000000E", "core")):
            self.assertEqual(names.crate(symbol), crate, symbol)

    def test_drop_glue_names_a_type_only_when_every_reference_agrees(self):
        for path in PACKETS:
            for r in json.loads((path / "census.json").read_bytes())["records"]:
                if r["label"].startswith("core::ptr::drop_in_place<"):
                    self.assertTrue(all(m == "=" for m, _, _ in r["references"]), r["id"])


if __name__ == "__main__":
    unittest.main()
