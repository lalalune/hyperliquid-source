"""#3912 unplaced compiler evidence and copy-conflict controls."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-005-i3912-ledger-copy-bindings"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def load(name):
    return json.loads((PACKET / name).read_bytes())


class ActionWireLedger(unittest.TestCase):
    def test_replay_static_elf(self):
        # Both scripts verify full ELF SHA, complete .text FDEs and saved comparisons.
        with tempfile.TemporaryDirectory() as d:
            dest = Path(d) / "proposals.json"
            for script in ("audit.py", "bind.py"):
                args = ["--candidate", str(dest)] if script == "bind.py" else []
                run = subprocess.run([sys.executable, "-B", str(PACKET / script), *args],
                                     cwd=ROOT, capture_output=True, text=True)
                self.assertEqual(run.returncode, 0, run.stderr)
                self.assertIn("ledger.tsv" if script == "audit.py" else "comparison.json", run.stdout)
            proposals = json.loads(dest.read_bytes())["windows"]
        self.assertEqual(len(proposals), 22)
        self.assertEqual({hex(w["start"]): w["prior_candidate"]["id"] for w in proposals},
                         {a: pin[0] for a, pin in load("pin3.json")["active"].items()})

    def test_unplaced_only(self):
        ix, report, live = (load(n) for n in ("unlinked.json", "comparison.json", "pin3.json"))
        b = (PACKET / "unlinked.bin").read_bytes()
        self.assertEqual((SHA, SHA), (ix["target_sha256"], report["target_sha256"]))
        records = report["records"]
        self.assertEqual({hex(r["start"]) for r in records}, set(live["active"]))
        self.assertEqual(len(records), 22)
        self.assertEqual(len(report["roles"]["traces"]), 14)
        self.assertEqual(len(report["roles"]["fdes"]), 72)
        self.assertEqual(sum(len(r["references"]) for r in records), 477)
        self.assertEqual(sum(a["prediction"] is not None for r in records for a in r["references"]), 421)
        self.assertEqual(sum(r["comparison"]["bytes"] for r in records), 18534)
        self.assertEqual(sum(r["comparison"]["raw_equal_bytes"] for r in records), 16757)
        self.assertEqual(sum(r["comparison"]["equal_non_relocation_bytes"] for r in records), 16626)
        for r in records:
            c = ix["sections"][r["compiler_sections"][0]]
            self.assertEqual(r["source_offset"], c["offset"])
            src = b[c["offset"]:c["offset"]+c["length"]]
            self.assertEqual(hashlib.sha256(src).hexdigest(), r["source_body_sha256"])
            self.assertEqual([f for f, w in c["fields"]], r["relocations"])
            self.assertEqual(len(src), r["end"] - r["start"])
            self.assertTrue(r["comparison"]["relocation_qualified"])
            self.assertFalse(r["comparison"]["raw_equal"])
            for f, w in c["fields"]:
                self.assertEqual(src[f["offset"]:f["offset"]+4], bytes(4))
            for ref in r["references"]:
                if ref["prediction"] is not None:
                    self.assertEqual(ref["prediction"], ref["observed"])

    def test_negative_evidence_preserved(self):
        report = load("comparison.json")
        by_start = {r["start"]: r for r in report["records"]}
        self.assertEqual(len(by_start[0x50C7B10]["compiler_sections"]), 2)
        anchor = report["anchors"]
        self.assertEqual(anchor["0x3d517e0"]["length"], 626)
        self.assertEqual(anchor["0x2ebf150"]["length"], 387)
        for s, off, actual, wrong in ((0x46C9B70, 136, 935, 931), (0x44B3E20, 856, 626, 1966)):
            edge, = (e["direct"] for e in by_start[s]["references"] if e["offset"] == off)
            self.assertEqual((edge["target_bytes"], edge["source_bytes"], edge["comparison"]),
                             (actual, wrong, "size"))
        entry = by_start[0x2F10D70]
        self.assertEqual([e["offset"] for e in entry["references"] if e["observed"] == "0x2ebf150"],
                         [437, 720, 1510, 2020, 2367, 2650])
