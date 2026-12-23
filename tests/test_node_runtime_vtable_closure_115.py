"""RE-012 node-runtime vtable closure (issue 3927): every vtable that holds a first-party node-runtime function
re-derives from #115, and every slot target except the listed open ones is a registered window."""
import csv
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-node115-node-runtime-vtable-closure"
OPEN = set(("0x2a98d90 0x2a9e0f0 0x2a9fca0 0x2ad5980 0x2ad6560 0x2ae1360 0x4e4cbb0 0x5a34440 0x5a35f50 0x5a3ede0 0x5a579d0 "
            "0x5a5c3f0 0x5a5c580 0x5a5c610 0x5a5e290 0x5a820d0 0x5a82670").split())


def registry():
    reg = json.loads((ROOT / "research/byte-windows.json").read_text())
    out = {}
    for p in ["research/byte-windows.json"] + reg.get("shards", []):
        for w in json.loads((ROOT / p).read_text()).get("windows", []):
            if w.get("target") == "node115":
                out[w["start"]] = w
    return out


class NodeRuntimeVtableClosureTests(unittest.TestCase):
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
        self.assertEqual(len(listed), 133)
        self.assertEqual(self.summary["vtables"], 133)
        self.assertEqual(self.summary["slots"], 195)

    def test_slot_targets_match_committed_list(self):
        committed = [(r["vtable_va"], r["slot"], r["target"])
                     for r in csv.DictReader((PACKET / "slots.tsv").open(), delimiter="\t")]
        self.assertEqual([(r["vtable_va"], r["slot"], r["target"]) for r in self.slots], committed)

    def test_slot_targets_registered_except_open(self):
        reg = registry()
        self.assertLessEqual(set(self.summary["uncompared_slot_targets"]), OPEN)
        for r in self.slots:
            if r["target"] not in OPEN:
                self.assertIn(int(r["target"], 16), reg, r["target"])

    def test_inventory_functions_in_data_are_in_vtables_or_task_tables(self):
        self.assertEqual(self.summary["of_those_outside_listed_vtables_inventory"], ["0x2b1df60", "0x2b20040"])
        self.assertEqual(self.summary["of_those_outside_listed_vtables"], [])

    def test_negative_control_shifted_vtable_is_rejected(self):
        rows = list(csv.DictReader((PACKET / "vtables.tsv").open(), delimiter="\t"))
        bad = Path(self.tmp.name) / "bad"
        bad.mkdir(exist_ok=True)
        text = (PACKET / "vtables.tsv").read_text().replace(rows[0]["vtable_va"] + "\t",
                                                              hex(int(rows[0]["vtable_va"], 16) + 8) + "\t", 1)
        (bad / "vtables.tsv").write_text(text)
        r = subprocess.run([sys.executable, str(PACKET / "verify.py"), "--out", str(bad), "--list", str(bad / "vtables.tsv")],
                           check=True, cwd=ROOT, capture_output=True)
        got = json.loads((bad / "summary.json").read_text())
        self.assertEqual(got["vtables_listed_not_rederived"], [hex(int(rows[0]["vtable_va"], 16) + 8)])


if __name__ == "__main__":
    unittest.main()
