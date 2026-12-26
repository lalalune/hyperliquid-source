"""ABCI unwind snapshot and source controls. The captured ELF is data only."""
import hashlib
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-i3923-abci-unwind-ledger"
spec = importlib.util.spec_from_file_location("abci_unwind_ledger", PACKET / "ledger.py")
ledger = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ledger)


class AbciUnwindLedger(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = ledger.uc.load_target()
        cls.rows = ledger.rows(PACKET / "ledger.tsv")
        cls.sources = ledger.rows(PACKET / "supplement.tsv")

    def test_snapshot_and_target(self):
        self.assertEqual(ledger.summary(self.rows), json.loads((PACKET / "summary.json").read_bytes()))
        starts = [int(r["start"], 16) for r in self.rows]
        self.assertEqual(starts, sorted(set(starts)))
        self.assertEqual(len(starts), 2392)
        for va, r in zip(starts, self.rows, strict=True):
            frame = self.target.frame(va)
            self.assertEqual(va + frame["range"], int(r["end"], 16))
            self.assertEqual(ledger.registry.frame_digest(frame), r["target_record"])
            self.assertEqual(ledger.registry.frame_sizes(frame), (int(r["fde_bytes"]), int(r["lsda_bytes"])))
            self.assertEqual(r["result"] == "open", r["evidence"] == "-")

    def test_replay_all_evidence(self):
        # Freeze membership only. A later registration or owner move must
        # not invalidate the historical list. ledger.py checks live membership.
        windows = {}
        for row in self.rows:
            va, end = int(row["start"], 16), int(row["end"], 16)
            windows[va] = dict(id=row["id"], end=end, target_body_sha256=hashlib.sha256(
                self.target.body(va, end - va)).hexdigest())
        live = ledger.reconcile(self.target, windows, self.sources)
        for old, new in zip(self.rows, live, strict=True):
            self.assertLessEqual(ledger.RANK[new["result"]], ledger.RANK[old["result"]], old["start"])
        self.assertEqual(len(self.sources), 43)
        self.assertEqual(len({row["start"] for row in self.sources}), 40)
        self.assertEqual({row["result"] for row in self.sources if row["start"] == "0x1f3d760"},
                         {"equal", "different"})

    def test_compiler_only(self):
        source = next(r for r in self.sources if r["field"] == "source_frame")
        with self.assertRaisesRegex(ValueError, "compiler frame path"):
            ledger.supplement(self.target, dict(source, field="target_frame"))
        with self.assertRaisesRegex(ValueError, "packet address"):
            ledger.supplement(self.target, dict(source, start="0x548ce30"))
        with self.assertRaisesRegex(ValueError, "duplicate supplemental"):
            ledger.reconcile(self.target, {}, [source, source])

    def test_new_objects_and_mutations(self):
        records = json.loads((PACKET / "frames.json").read_bytes())["records"]
        self.assertEqual(len(records), 5)
        for r in records:
            want = self.target.frame(r["start"])
            have = r["compiled"]
            self.assertEqual(ledger.classify(have, want), "padding" if r["start"] == 0x41f9720 else "equal")
            with self.assertRaisesRegex(ValueError, "unlinked"):
                ledger.classify(dict(have, start=r["start"]), want)
            for change in (dict(range=have["range"] + 1), dict(cie="00"), dict(lsda="00"),
                           dict(personality="other"), dict(types=["other"])):
                self.assertEqual(ledger.classify(dict(have, **change), want), "different")
