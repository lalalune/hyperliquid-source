"""RE-007-node115-p03-consensus-record-drop: offline comparison and controls."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-007-node115-p03-consensus-record-drop"
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


class ConsensusRecordDrop(unittest.TestCase):
    def test_manifest(self):
        listed = set()
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ")
            listed.add(name)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        present = {p.relative_to(PACKET).as_posix() for p in PACKET.rglob("*") if p.is_file() and "__pycache__" not in p.parts}
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-007-node115-p03-consensus-record-drop/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'build.sh', 'offline.log', 'packet.json', 'probe/crec/Cargo.lock', 'probe/crec/Cargo.toml', 'probe/crec/src/main.rs', 'records.json', 'tools/packet.py', 'tools/relmatch.py', 'tools/relnode.py', 'tools/relobj.py'])
        self.assertEqual(listed | {"MANIFEST.sha256"}, present)

    def test_records(self):
        data = json.loads((PACKET / "records.json").read_text())
        self.assertEqual((data["target_sha256"], data["captured_binary_executed"]), (TARGET, False))
        self.assertEqual((len(data["records"]), sum(r["end"] - r["start"] for r in data["records"])), (1, 282))
        for record in data["records"]:
            self.assertLessEqual({f["outcome"] for f in record["resolution"]}, {"equal", "stand-in", "registered"})

    def test_offline_check(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "tools/packet.py"), str(PACKET), "--check"],
                             capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("1 functions, 282 bytes", run.stdout)
        self.assertIn("0 differences outside", run.stdout)


if __name__ == "__main__":
    unittest.main()
