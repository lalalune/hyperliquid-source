import hashlib
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-005-node115-serialization-relocation-audit"


class SerializationRelocationAudit115Tests(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-005-node115-serialization-relocation-audit/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'offline.log', 'records.json', 'verify.py'])
        lines = (PACKET / "MANIFEST.sha256").read_text().splitlines()
        self.assertEqual(len(lines), 4)
        for line in lines:
            digest, name = line.split()
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_fields_and_destinations_are_rederived(self):
        result = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], cwd=ROOT,
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout[-2000:] + result.stderr[-2000:])
        out = result.stdout
        self.assertIn("windows 192, 101429 bytes, FDE extents exact; rebuild equals target in 186", out)
        self.assertIn("relocation rows 1637 on matching fields (PLT32 802, PC32 305, GOTPCREL 320, "
                      "untyped 210)", out)
        self.assertIn("prior-to-current rebuild changes: 155 windows, 4525 bytes, 1279 fields, "
                      "all inside relocation fields", out)
        self.assertIn("PC-relative fields leaving a window without a row: 0", out)
        self.assertIn("recorded destinations 770/770; data 20/20; callee 50/50; target_size 21/21; "
                      "constant_va 12/12", out)
        self.assertIn("function destinations 333, all FDE starts; registered at snapshot 332; "
                      "unregistered 0x57dbf80", out)
        self.assertIn("PASS, 7 of 7 corrupted controls rejected", out)


if __name__ == "__main__":
    unittest.main()
