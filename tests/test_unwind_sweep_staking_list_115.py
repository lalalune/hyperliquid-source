"""RE-002-i11364-unwind-sweep-staking-list: the nine verdicts follow from compiled records, and changed records are refused."""
import hashlib
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i11364-unwind-sweep-staking-list"
SPEC = importlib.util.spec_from_file_location("unwind_sweep_staking_list_115", PACKET / "verify.py")
mod = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mod)


class UnwindSweepStakingList115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = mod.uc.load_target()

    def test_manifest(self):
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()), ['README.md', 'compiled.jsonl', 'offline.log', 'results.tsv', 'sources.tsv', 'verify.py'])
        listed = dict(reversed(line.split("  ", 1)) for line in (PACKET / "MANIFEST.sha256").read_text().splitlines())
        self.assertEqual(set(listed), {p.name for p in PACKET.iterdir() if p.is_file()} - {"MANIFEST.sha256"})
        for name, digest in listed.items():
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_rows_follow_from_the_compiled_records(self):
        body = mod.table(self.target, mod.compiled(), mod.given())
        self.assertEqual((PACKET / "results.tsv").read_text(), mod.text(body))
        self.assertEqual([r[0] for r in body if r[1] == "padding"], ["0x55f3d50"])
        self.assertEqual(sum(r[1] == "equal" for r in body), 8)

    def test_the_shared_ledger_takes_the_rows(self):
        merged = mod.registry.import_ledgers(self.target)
        for start, result, digest, _, _ in mod.table(self.target, mod.compiled(), mod.given()):
            self.assertIn(merged[int(start, 16)]["result"], ("equal", result), start)

    def test_changed_records_are_refused(self):
        self.assertEqual(mod.controls(self.target, mod.compiled(), mod.given()), 5)


if __name__ == "__main__":
    unittest.main()
