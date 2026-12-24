"""RE-002 #11364: the 13 call-site windows re-derive from node #115 and the negative controls are rejected."""
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research" / "work-items" / "RE-002-i11364-callsite-windows"
spec = importlib.util.spec_from_file_location(
    "unwind_bulk_compare", ROOT / "research/work-items/RE-002-node115-unwind-comparison/compare.py")
compare = importlib.util.module_from_spec(spec)
spec.loader.exec_module(compare)

# Windows of records.json that the bulk ledger closed after it was written (d55d4dbcdf). They, and the windows
# records.json itself calls settled, must stay closed; any other window of records.json may close later.
CLOSED_SINCE = {0x3f1b650, 0x3f219a0, 0x3f25bd0}


def agree(target, doc, ledger):
    """Every call-site-ranges window of the bulk ledger is an open window of records.json; every other window of
    records.json is closed there by a kept build (compare.closed_by_kept_build), and the settled ones must be."""
    require = compare.unwind.require
    records = {int(r["start"], 16): r for r in doc["windows"]}
    for va, row in ledger.items():
        if row[0] == "call-site-ranges":
            require(va in records and records[va]["status"] == "open" and va not in CLOSED_SINCE,
                    f"{va:#x}: bulk ledger dispute not an open window of records.json")
    for va, r in records.items():
        if ledger.get(va, ("-",))[0] != "call-site-ranges":
            require(compare.closed_by_kept_build(target, va, "call-site-ranges", ledger),
                    f"{va:#x}: bulk ledger changed without a kept build")


class CallsiteWindows115Test(unittest.TestCase):
    def test_static_verify(self):
        proc = subprocess.run([sys.executable, str(PACKET / "verify.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("13/13 windows re-derived, 7 settled, 6/6 negative controls rejected", proc.stdout)

    def test_records_match_the_bulk_ledger(self):
        doc = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(doc["target"]["sha256"], "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        agree(compare.unwind.load_target(), doc, compare.ledger())
        self.assertEqual(sorted(r["class"] for r in doc["windows"]), [1] * 7 + [2] * 5 + [3])

    def test_window_closed_by_a_kept_build_is_allowed(self):
        target, doc, ledger = compare.unwind.load_target(), json.loads((PACKET / "records.json").read_text()), compare.ledger()
        disputed = sorted(va for va, row in ledger.items() if row[0] == "call-site-ranges")
        if not disputed:
            self.skipTest("no call-site window left open in the bulk ledger")
        # A later kept build that closes one more of them (0x1542210 as of d55d4dbcdf) must not break the check.
        va = disputed[0]
        agree(target, doc, dict(ledger) | {va: ("equal", compare.digest(target.frame(va)), "amend.py: control")})

    def test_reopened_or_unproven_change_is_rejected(self):
        target, doc, ledger = compare.unwind.load_target(), json.loads((PACKET / "records.json").read_text()), compare.ledger()
        good = compare.digest(target.frame(0x1542210))
        described = {int(r["start"], 16) for r in doc["windows"]}
        other = next(va for va, row in sorted(ledger.items()) if row[0] == "equal" and va not in described)
        cases = {
            # Equal to open: windows the ledger closed, settled here (0x3bfa110) or since (0x3f1b650), reopened.
            "settled window reopened": {0x3bfa110: ("call-site-ranges",) + ledger[0x3bfa110][1:]},
            "closed window reopened": {0x3f1b650: ("call-site-ranges",) + ledger[0x3f1b650][1:]},
            # Open to equal without a kept build, or with a record that is not the node's.
            "closed without a kept build": {0x1542210: ("equal", good, "")},
            "closed with a foreign record": {0x1542210: ("equal", "0" * 16, "amend.py: control")},
            # Equal to open for a window records.json does not describe.
            "equal window outside records.json reopened": {other: ("call-site-ranges",) + ledger[other][1:]},
        }
        for name, changed in cases.items():
            with self.subTest(name), self.assertRaisesRegex(ValueError, "bulk ledger"):
                agree(target, doc, dict(ledger) | changed)


if __name__ == "__main__":
    unittest.main()
