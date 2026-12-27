import csv
import hashlib
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-005-node115-serialization-call-target-closure"
STABLE = ("target_va", "size", "how", "counted_callers")


def stable(path):
    return [tuple(r[k] for k in STABLE) for r in csv.DictReader(path.open(), delimiter="\t")]


class SerializationCallTargetClosure115Tests(unittest.TestCase):
    def test_manifest(self):
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()}, {'README.md', 'calltargets.py', 'got.tsv', 'offline.log', 'summary.json', 'targets.tsv', 'verify.py', 'vtable-targets.tsv', 'vtables.py'})
        lines = (PACKET / "MANIFEST.sha256").read_text().splitlines()
        self.assertEqual(len(lines), 9)
        for line in lines:
            digest, name = line.split()
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_tables_reproduce(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = subprocess.run([sys.executable, "-B", str(PACKET / "calltargets.py"), "--out", tmp],
                                 cwd=ROOT, capture_output=True, text=True)
            self.assertEqual(out.returncode, 0, out.stderr[-2000:])
            self.assertIn('"counted_functions": 192', out.stdout)
            self.assertIn('"distinct_targets": 333', out.stdout)
            self.assertEqual((Path(tmp) / "got.tsv").read_text(), (PACKET / "got.tsv").read_text())
            self.assertEqual(stable(Path(tmp) / "targets.tsv"), stable(PACKET / "targets.tsv"))

    def test_vtable_slots_reproduce(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = subprocess.run([sys.executable, "-B", str(PACKET / "vtables.py"), "--out", tmp],
                                 cwd=ROOT, capture_output=True, text=True)
            self.assertEqual(out.returncode, 0, out.stderr[-2000:])
            self.assertIn("data objects 16, code-pointer slots 18, distinct targets 17", out.stdout)
            self.assertEqual([l.split("\t")[:5] for l in (Path(tmp) / "vtable-targets.tsv").read_text().splitlines()],
                             [l.split("\t")[:5] for l in (PACKET / "vtable-targets.tsv").read_text().splitlines()])

    def test_objdump_readelf_agree(self):
        out = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stdout[-2000:] + out.stderr[-2000:])
        self.assertIn("targets 333, got slots 44 (imports memcmp,memcpy), disagreements 0", out.stdout)
        self.assertEqual(out.stdout.count(": detected"), 3)


if __name__ == "__main__":
    unittest.main()
