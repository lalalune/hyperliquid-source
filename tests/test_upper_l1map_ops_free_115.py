import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ITEM = ROOT / "research/work-items/RE-001-node115-upper-l1map-ops-free"
OPS = ROOT / "research/work-items/RE-001-node115-alt-l1map-ops"


class UpperL1MapOpsFree(unittest.TestCase):
    def test_stored_bodies_still_equal_the_node(self):
        out = subprocess.run([sys.executable, "-B", str(ITEM / "rebuild.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr[-2000:])
        totals = json.loads(out.stdout.strip().splitlines()[-1])
        self.assertEqual((totals["windows"], totals["bytes"]), (31, 6206))

    def test_shard_matches_records(self):
        out = subprocess.run([sys.executable, "-B", str(ITEM / "register.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr[-2000:])

    def test_upper_half_and_disjoint_from_ops_packet(self):
        sys.path.insert(0, str(ROOT / "tools"))
        from elftools.elf.elffile import ELFFile
        with open(ROOT / "artifacts/node/115/hl-node", "rb") as handle:
            text = ELFFile(handle).get_section_by_name(".text")
            mid = text["sh_addr"] + text["sh_size"] // 2
        mine = json.loads((ITEM / "records.json").read_text())["records"]
        ops = {r["start"] for r in json.loads((OPS / "records.json").read_text())["records"]}
        self.assertTrue(all(r["start"] >= mid for r in mine))
        self.assertFalse({r["start"] for r in mine} & ops)

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-upper-l1map-ops-free/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'callees.py', 'offline.log', 'rebuild.py', 'records.json', 'register.py'])
        import hashlib
        for line in (ITEM / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((ITEM / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
