"""Replay of RE-002-i3929-rmp-map-seqs (node 115, issue 3929)."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i3929-rmp-map-seqs"
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import load_registry  # noqa: E402
import runpy  # noqa: E402
vaults_before = runpy.run_path(str(ROOT / "research/work-items/RE-001-node115-vaults-binary-inventory/vaults_moves.py"))["before"]  # owners before the moves of that packet


class RmpMapSeqs(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i3929-rmp-map-seqs/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'crates.txt', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/base/Cargo.toml', 'harness/base/src/lib.rs', 'harness/s112x11/Cargo.toml', 'harness/s112x11/src/lib.rs', 'harness/s187x1/Cargo.toml', 'harness/s187x1/src/lib.rs', 'harness/s191x22/Cargo.toml', 'harness/s191x22/src/lib.rs', 'harness/s198x22/Cargo.toml', 'harness/s198x22/src/lib.rs', 'harness/s22x2/Cargo.toml', 'harness/s22x2/src/lib.rs', 'harness/s28x19/Cargo.toml', 'harness/s28x19/src/lib.rs', 'harness/s29x17/Cargo.toml', 'harness/s29x17/src/lib.rs', 'harness/s30x4/Cargo.toml', 'harness/s30x4/src/lib.rs', 'harness/s31x19/Cargo.toml', 'harness/s31x19/src/lib.rs', 'harness/s31x9/Cargo.toml', 'harness/s31x9/src/lib.rs', 'harness/s32x19/Cargo.toml', 'harness/s32x19/src/lib.rs', 'harness/s32x22/Cargo.toml', 'harness/s32x22/src/lib.rs', 'harness/s33x17/Cargo.toml', 'harness/s33x17/src/lib.rs', 'harness/s33x5/Cargo.toml', 'harness/s33x5/src/lib.rs', 'harness/s34x20/Cargo.toml', 'harness/s34x20/src/lib.rs', 'harness/s34x21/Cargo.toml', 'harness/s34x21/src/lib.rs', 'harness/s37x0/Cargo.toml', 'harness/s37x0/src/lib.rs', 'harness/s37x10/Cargo.toml', 'harness/s37x10/src/lib.rs', 'harness/s37x8/Cargo.toml', 'harness/s37x8/src/lib.rs', 'harness/s38x11/Cargo.toml', 'harness/s38x11/src/lib.rs', 'harness/s38x15/Cargo.toml', 'harness/s38x15/src/lib.rs', 'harness/s44x23/Cargo.toml', 'harness/s44x23/src/lib.rs', 'harness/s46x6/Cargo.toml', 'harness/s46x6/src/lib.rs', 'harness/s47x7/Cargo.toml', 'harness/s47x7/src/lib.rs', 'harness/s48x6/Cargo.toml', 'harness/s48x6/src/lib.rs', 'harness/s54x7/Cargo.toml', 'harness/s54x7/src/lib.rs', 'harness/s67x16/Cargo.toml', 'harness/s67x16/src/lib.rs', 'harness/s68x23/Cargo.toml', 'harness/s68x23/src/lib.rs', 'harness/s75x10/Cargo.toml', 'harness/s75x10/src/lib.rs', 'harness/s75x16/Cargo.toml', 'harness/s75x16/src/lib.rs', 'harness/src/main.rs', 'harness/vals/Cargo.toml', 'harness/vals/src/lib.rs', 'offline.log', 'records.json', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(maxsplit=1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_replay_and_controls(self):
        out = subprocess.run([sys.executable, str(PACKET / "verify.py")], capture_output=True, text=True, check=True).stdout
        self.assertIn(out.strip(), (PACKET / "offline.log").read_text())

    def test_windows_are_dependency_code(self):
        records = {r["start"]: r for r in json.loads((PACKET / "records.json").read_text())["records"]}
        mine = [w for w in vaults_before(load_registry(ROOT)["windows"]) if w["source"]["path"].startswith(PACKET.relative_to(ROOT).as_posix() + "/")]
        self.assertTrue(mine)
        for w in mine:
            self.assertEqual((w["component"], w["dependency"]), ("foundation", "vendored-crates"))
            self.assertEqual(w["end"], records[w["start"]]["end"])


if __name__ == "__main__":
    unittest.main()
