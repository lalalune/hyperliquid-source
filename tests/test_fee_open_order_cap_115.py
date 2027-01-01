"""RE-004 node #115 open-order caps 0x2a82220, 0x5495210, 0x5495680, 0x2b91990: relocation-qualified identity replay."""

import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-004-node115-open-order-cap"


class OpenOrderCap115Tests(unittest.TestCase):
    def test_verify_replay(self):
        p = subprocess.run([sys.executable, str(PACKET / "verify.py")], cwd=ROOT,
                           capture_output=True, text=True, check=False)
        self.assertEqual(p.returncode, 0, p.stderr or p.stdout)
        self.assertIn("\"bytes\": 914, \"raw_equal_bytes\": 808, \"relocation_qualified\": True".replace("\"", chr(39)), p.stdout)
        self.assertIn("27 relocations bound, 914 one-bit corruptions rejected", p.stdout)
        self.assertIn("\"bytes\": 1121, \"raw_equal_bytes\": 1005, \"relocation_qualified\": True".replace("\"", chr(39)), p.stdout)
        self.assertIn("31 relocations bound, 1121 one-bit corruptions rejected", p.stdout)
        self.assertIn("\"bytes\": 1042, \"raw_equal_bytes\": 954, \"relocation_qualified\": True".replace("\"", chr(39)), p.stdout)
        self.assertIn("22 relocations bound, 1042 one-bit corruptions rejected", p.stdout)
        self.assertIn("4 functions, 4198 bytes", p.stdout)

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-004-node115-open-order-cap/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'negative.py', 'offline.log', 'rebuilt.hex', 'records.json', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_records(self):
        recs = json.loads((PACKET / "records.json").read_text())["records"]
        self.assertEqual([(r["start"], r["end"], len(r["relocations"])) for r in recs],
                         [(0x2A82220, 0x2A825B2, 27), (0x5495210, 0x5495671, 31), (0x5495680, 0x5495AE1, 31),
                          (0x2B91990, 0x2B91DA2, 22)])
        self.assertTrue(all(r["comparison"]["relocation_qualified"] for r in recs))

    def test_ledger_window(self):
        sys.path.insert(0, str(ROOT / "tools"))
        from byte_progress import load_registry
        ledger = load_registry(ROOT)
        spans = {(w["start"], w["end"]) for w in ledger["windows"] if w["component"] == "fees"}
        self.assertIn((0x2A82220, 0x2A825B2), spans)
        self.assertIn((0x5495210, 0x5495671), spans)
        self.assertIn((0x5495680, 0x5495AE1), spans)
        self.assertIn((0x2B91990, 0x2B91DA2), spans)


if __name__ == "__main__":
    unittest.main()
