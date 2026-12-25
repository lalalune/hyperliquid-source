import csv
import hashlib
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-011-i3918-evm-call-targets"
STABLE = ("target_va", "size", "how", "counted_callers")


def stable(path):
    return [tuple(r[k] for k in STABLE) for r in csv.DictReader(path.open(), delimiter="\t")]


class EvmCallTargets115Tests(unittest.TestCase):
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
            self.assertIn('"counted_functions": 648', out.stdout)
            self.assertIn('"distinct_targets": 2257', out.stdout)
            self.assertEqual((Path(tmp) / "got.tsv").read_text(), (PACKET / "got.tsv").read_text())
            self.assertEqual(stable(Path(tmp) / "targets.tsv"), stable(PACKET / "targets.tsv"))

    def test_leads_reproduce(self):
        out = subprocess.run([sys.executable, "-B", str(PACKET / "leads.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr[-2000:])
        self.assertIn(out.stdout, (PACKET / "offline.log").read_text())
        self.assertIn("parentHashsha3UnclesminerstateRoot", out.stdout)

    def test_vtable_slots_reproduce(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = subprocess.run([sys.executable, "-B", str(PACKET / "vtables.py"), "--out", tmp],
                                 cwd=ROOT, capture_output=True, text=True)
            self.assertEqual(out.returncode, 0, out.stderr[-2000:])
<<<<<<< HEAD
            self.assertIn("data.rel.ro destinations 356,", out.stdout)
            now, committed = ({name: {tuple(l.split("\t")) for l in (d / name).read_text().splitlines()[1:]}
                               for name in ("vtable-targets.tsv", "vtable-gaps.tsv")} for d in (Path(tmp), PACKET))
            # A new data window opens more slots and closes gaps. No listed slot -> target may change or vanish.
            slots = [{(r[2], r[3], r[4]) for r in t["vtable-targets.tsv"]} for t in (now, committed)]
            self.assertEqual(len(slots[1]), 60)
            self.assertLessEqual(slots[1], slots[0])
            gaps = [{r[0] for r in t["vtable-gaps.tsv"]} for t in (now, committed)]
            self.assertEqual(len(gaps[1]), 106)
            self.assertLessEqual(gaps[0], gaps[1])
=======
            def rows(path, columns):
                with path.open(newline="") as f:
                    return {tuple(r[c] for c in columns) for r in csv.DictReader(f, delimiter="\t")}

            # A data window registered later can only show more slots and close gaps.
            slot, gap = ("slot_va", "target_va", "size"), ("address", "users", "relative_slot", "slot_target", "slot_is_function")
            old, new = (rows(d / "vtable-targets.tsv", slot) for d in (PACKET, Path(tmp)))
            self.assertEqual(len(old), 52)
            self.assertLessEqual(old, new)
            old, new = (rows(d / "vtable-gaps.tsv", gap) for d in (PACKET, Path(tmp)))
            self.assertTrue(new)
            self.assertLessEqual(new, old)
>>>>>>> origin/main

    def test_objdump_readelf_agree(self):
        out = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stdout[-2000:] + out.stderr[-2000:])
        self.assertIn("functions decoded 648, edges 5813, targets 2257, got slots 215 (imports bcmp,memcmp,memcpy,memmove,memset), disagreements 0", out.stdout)
        self.assertEqual(out.stdout.count(": detected"), 3)


if __name__ == "__main__":
    unittest.main()
