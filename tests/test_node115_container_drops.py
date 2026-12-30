"""RE-007-node115-container-drops: offline comparison, controls and the target facts of its README."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-007-node115-container-drops"
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


class ContainerDrops(unittest.TestCase):
    def test_manifest(self):
        listed = set()
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ")
            listed.add(name)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        present = {p.relative_to(PACKET).as_posix() for p in PACKET.rglob("*") if p.is_file() and "__pycache__" not in p.parts}
        self.assertEqual(listed | {"MANIFEST.sha256"}, present)
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-007-node115-container-drops/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'build.sh', 'offline.log', 'packet.json', 'probe/pair/Cargo.lock', 'probe/pair/Cargo.toml', 'probe/pair/src/main.rs', 'probe/queue/Cargo.lock', 'probe/queue/Cargo.toml', 'probe/queue/src/main.rs', 'probe/rows/Cargo.lock', 'probe/rows/Cargo.toml', 'probe/rows/src/main.rs', 'probe/shared/Cargo.lock', 'probe/shared/Cargo.toml', 'probe/shared/src/main.rs', 'probe/writers/Cargo.lock', 'probe/writers/Cargo.toml', 'probe/writers/src/main.rs', 'records.json', 'tools/packet.py', 'tools/relmatch.py', 'tools/relnode.py', 'tools/relobj.py'])

    def test_records(self):
        data = json.loads((PACKET / "records.json").read_text())
        self.assertEqual((data["target_sha256"], data["captured_binary_executed"]), (TARGET, False))
        self.assertEqual((len(data["records"]), sum(r["end"] - r["start"] for r in data["records"])), (14, 4601))
        for record in data["records"]:
            self.assertLessEqual({f["outcome"] for f in record["resolution"]}, {"equal", "stand-in", "registered"})

    def test_offline_check(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "tools/packet.py"), str(PACKET), "--check"],
                             capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("14 functions, 4601 bytes", run.stdout)
        self.assertIn("0 differences outside", run.stdout)


if __name__ == "__main__":
    unittest.main()
