"""RE-001 foundation vtable closure: every vtable that holds a first-party foundation function re-derives from #115
and every slot target is a registered window."""
import csv
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-foundation-vtable-closure"


def registry():
    reg = json.loads((ROOT / "research/byte-windows.json").read_text())
    out = {}
    for p in ["research/byte-windows.json"] + reg.get("shards", []):
        for w in json.loads((ROOT / p).read_text()).get("windows", []):
            if w.get("target") == "node115":
                out[w["start"]] = w
    return out


class FoundationVtableClosureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        subprocess.run([sys.executable, str(PACKET / "verify.py"), "--out", cls.tmp.name], check=True, cwd=ROOT,
                       capture_output=True)
        cls.out = Path(cls.tmp.name)
        cls.summary = json.loads((cls.out / "summary.json").read_text())
        cls.slots = list(csv.DictReader((cls.out / "slots.tsv").open(), delimiter="\t"))

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_every_listed_vtable_rederives_from_the_elf(self):
        self.assertEqual(self.summary["vtables_listed_not_rederived"], [])
        listed = list(csv.DictReader((PACKET / "vtables.tsv").open(), delimiter="\t"))
        self.assertEqual(len(listed), 648)
        self.assertEqual(self.summary["vtables"], 648)
        self.assertEqual(self.summary["slots"], 701)
        self.assertEqual(sum(int(r["slots"]) for r in listed), 701)
        for r in listed:
            self.assertEqual(int(r["size"]) % int(r["align"]), 0, r["vtable_va"])

    def test_a_last_method_is_not_read_as_the_next_vtable(self):
        # 0x643b648: drop 0x2776be0, size 56, align 8, Debug 0x2b47620; then 0x643b668: no drop, size 8, align 8, Debug.
        slots = {}
        for r in self.slots:
            slots.setdefault(r["vtable_va"], []).append((r["slot"], r["target"]))
        self.assertEqual(slots["0x643b648"], [("drop", "0x2776be0"), ("0", "0x2b47620")])
        self.assertEqual(slots["0x643b668"], [("0", "0x2a8d5c0")])
        self.assertNotIn("0x643b660", slots)

    def test_no_foundation_window_in_data_rel_ro_outside_a_listed_vtable(self):
        # The registry grows, so count the first-party foundation targets of the slots instead of pinning a number.
        reg = registry()
        first_party = {r["target"] for r in self.slots if reg[int(r["target"], 16)]["component"] == "foundation"
                       and not reg[int(r["target"], 16)].get("dependency")}
        self.assertGreaterEqual(len(first_party), 145)
        self.assertEqual(self.summary["first_party_foundation_windows_referenced_from_data_rel_ro"], len(first_party))
        self.assertEqual(self.summary["of_those_outside_listed_vtables"], [])

    def test_slot_targets_match_committed_list(self):
        committed = [(r["vtable_va"], r["slot"], r["target"])
                     for r in csv.DictReader((PACKET / "slots.tsv").open(), delimiter="\t")]
        self.assertEqual([(r["vtable_va"], r["slot"], r["target"]) for r in self.slots], committed)

    def test_every_slot_target_is_registered(self):
        reg = registry()
        self.assertEqual(self.summary["uncompared_slot_targets"], [])
        for r in self.slots:
            self.assertIn(int(r["target"], 16), reg, r["target"])


if __name__ == "__main__":
    unittest.main()
