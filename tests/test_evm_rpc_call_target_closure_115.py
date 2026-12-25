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
            self.assertIn('"counted_functions": 192', out.stdout)
            self.assertIn('"distinct_targets": 651', out.stdout)
            self.assertEqual((Path(tmp) / "got.tsv").read_text(), (PACKET / "got.tsv").read_text())
            self.assertEqual(stable(Path(tmp) / "targets.tsv"), stable(PACKET / "targets.tsv"))

    def test_leads_reproduce(self):
        out = subprocess.run([sys.executable, "-B", str(PACKET / "leads.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr[-2000:])
        self.assertIn(out.stdout, (PACKET / "offline.log").read_text())
        self.assertIn("alloy-rpc-types-eth/src/filter.rs:1072:21", out.stdout)

    def test_vtable_slots_reproduce(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = subprocess.run([sys.executable, "-B", str(PACKET / "vtables.py"), "--out", tmp],
                                 cwd=ROOT, capture_output=True, text=True)
            self.assertEqual(out.returncode, 0, out.stderr[-2000:])
            self.assertIn("objects examined 175, code-pointer slots 60, distinct targets 40", out.stdout)
            for name in ("vtable-targets.tsv", "vtable-gaps.tsv"):
                self.assertEqual([l.split("\t")[:5] for l in (Path(tmp) / name).read_text().splitlines()],
                                 [l.split("\t")[:5] for l in (PACKET / name).read_text().splitlines()])

    def test_objdump_readelf_agree(self):
        out = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stdout[-2000:] + out.stderr[-2000:])
        self.assertIn("functions decoded 192, edges 2343, targets 651, got slots 133 (imports bcmp,memcpy,memmove), disagreements 0", out.stdout)
        self.assertEqual(out.stdout.count(": detected"), 3)


if __name__ == "__main__":
    unittest.main()
