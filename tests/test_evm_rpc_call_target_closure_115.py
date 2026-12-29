import csv
import hashlib
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-011-i3922-evm-rpc-call-targets"
STABLE = ("target_va", "size", "how", "counted_callers")


def stable(path):
    return [tuple(r[k] for k in STABLE) for r in csv.DictReader(path.open(), delimiter="\t")]


class EvmRpcCallTargetClosure115Tests(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-i3922-evm-rpc-call-targets/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'calltargets.py', 'got.tsv', 'leads.py', 'offline.log', 'report.py', 'summary.json', 'targets.tsv', 'verify.py', 'vtable-gaps.tsv', 'vtable-targets.tsv', 'vtables.py'])
        lines = (PACKET / "MANIFEST.sha256").read_text().splitlines()
        self.assertEqual(len(lines), 12)
        for line in lines:
            digest, name = line.split()
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_tables_reproduce(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = subprocess.run([sys.executable, "-B", str(PACKET / "calltargets.py"), "--out", tmp],
                                 cwd=ROOT, capture_output=True, text=True)
            self.assertEqual(out.returncode, 0, out.stderr[-2000:])
            self.assertIn('"counted_functions": 194', out.stdout)
            self.assertIn('"distinct_targets": 655', out.stdout)
            self.assertEqual((Path(tmp) / "got.tsv").read_text(), (PACKET / "got.tsv").read_text())
            self.assertEqual(stable(Path(tmp) / "targets.tsv"), stable(PACKET / "targets.tsv"))

    def test_leads_reproduce(self):
        out = subprocess.run([sys.executable, "-B", str(PACKET / "leads.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr[-2000:])
        self.assertIn(out.stdout, (PACKET / "offline.log").read_text())
        self.assertIn("alloy-rpc-types-eth/src/filter.rs:1072:21", out.stdout)

    def test_vtable_slots_reproduce(self):
        import re
        with tempfile.TemporaryDirectory() as tmp:
            out = subprocess.run([sys.executable, "-B", str(PACKET / "vtables.py"), "--out", tmp],
                                 cwd=ROOT, capture_output=True, text=True)
            self.assertEqual(out.returncode, 0, out.stderr[-2000:])
            m = re.search(r"objects examined (\d+), code-pointer slots (\d+), distinct targets (\d+)", out.stdout)
            self.assertIsNotNone(m, out.stdout)
            self.assertIn("data.rel.ro destinations 191,", out.stdout)
            self.assertGreaterEqual(int(m.group(1)), 175)
            self.assertGreaterEqual(int(m.group(2)), 77)
            self.assertGreaterEqual(int(m.group(3)), 57)
            # As more .data.rel.ro data windows are registered, every recorded #115 code-pointer slot
            # must remain present with identical (slot_va, target_va, size) and gaps may only shrink.
            live_targets = {tuple(l.split("\t")[2:5]) for l in (Path(tmp) / "vtable-targets.tsv").read_text().splitlines()[1:]}
            rec_targets = {tuple(l.split("\t")[2:5]) for l in (PACKET / "vtable-targets.tsv").read_text().splitlines()[1:]}
            self.assertTrue(rec_targets <= live_targets, f"missing recorded slots: {sorted(rec_targets - live_targets)[:5]}")
            live_gaps = {tuple(l.split("\t")[:5]) for l in (Path(tmp) / "vtable-gaps.tsv").read_text().splitlines()[1:]}
            rec_gaps = {tuple(l.split("\t")[:5]) for l in (PACKET / "vtable-gaps.tsv").read_text().splitlines()[1:]}
            self.assertTrue(live_gaps <= rec_gaps, f"unexpected new gaps: {sorted(live_gaps - rec_gaps)[:5]}")

    def test_objdump_readelf_agree(self):
        out = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stdout[-2000:] + out.stderr[-2000:])
        self.assertIn("functions decoded 194, edges 2363, targets 655, got slots 134 (imports bcmp,memcpy,memmove), disagreements 0", out.stdout)
        self.assertEqual(out.stdout.count(": detected"), 3)


if __name__ == "__main__":
    unittest.main()