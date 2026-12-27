"""RE-011-i3922-code-read-1226: the eth_getCode read closure at 0x2a4c480."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-011-i3922-code-read-1226"


def body(shift):
    code = f"import sys;sys.path.insert(0,{str(PACKET)!r});import place;sys.stdout.buffer.write(place.place({shift}))"
    return subprocess.run([sys.executable, "-B", "-c", code], check=True, capture_output=True).stdout


class CodeRead(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-i3922-code-read-1226/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'cases.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/sampler/Cargo.toml', 'harness/sampler/src/lib.rs', 'harness/src/lock.rs', 'harness/src/main.rs', 'harness/src/model.rs', 'harness/src/reads.rs', 'offline.log', 'place.py', 'placed.bin', 'records.json', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_replay_and_controls(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), "--controls"], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("verified 1 functions 3162 bytes", run.stdout)

    def test_operands_come_from_the_bindings(self):
        placed = (PACKET / "placed.bin").read_bytes()
        self.assertEqual(body(0), placed)
        self.assertNotEqual(body(1), placed)

    def test_window(self):
        rows = json.loads((ROOT / "research/byte-windows/api7-evm-rpc-1226.json").read_text())["windows"]
        row = next(r for r in rows if r["start"] == 0x2A4C480)
        self.assertEqual((row["end"], row["component"], row["source"]["body_sha256"]), (0x2A4D0DA, "evm-rpc", row["target_body_sha256"]))


if __name__ == "__main__":
    unittest.main()
