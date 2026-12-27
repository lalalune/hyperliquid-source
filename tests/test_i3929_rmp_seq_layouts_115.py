"""Replay of RE-002-i3929-rmp-seq-layouts (node 115, issue 3929)."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i3929-rmp-seq-layouts"
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import load_registry  # noqa: E402


class RmpSeqLayouts(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i3929-rmp-seq-layouts/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/base/Cargo.toml', 'harness/base/src/lib.rs', 'harness/mnest0/Cargo.toml', 'harness/mnest0/src/lib.rs', 'harness/mnest1/Cargo.toml', 'harness/mnest1/src/lib.rs', 'harness/mnest10/Cargo.toml', 'harness/mnest10/src/lib.rs', 'harness/mnest11/Cargo.toml', 'harness/mnest11/src/lib.rs', 'harness/mnest12/Cargo.toml', 'harness/mnest12/src/lib.rs', 'harness/mnest13/Cargo.toml', 'harness/mnest13/src/lib.rs', 'harness/mnest14/Cargo.toml', 'harness/mnest14/src/lib.rs', 'harness/mnest15/Cargo.toml', 'harness/mnest15/src/lib.rs', 'harness/mnest16/Cargo.toml', 'harness/mnest16/src/lib.rs', 'harness/mnest17/Cargo.toml', 'harness/mnest17/src/lib.rs', 'harness/mnest18/Cargo.toml', 'harness/mnest18/src/lib.rs', 'harness/mnest19/Cargo.toml', 'harness/mnest19/src/lib.rs', 'harness/mnest2/Cargo.toml', 'harness/mnest2/src/lib.rs', 'harness/mnest3/Cargo.toml', 'harness/mnest3/src/lib.rs', 'harness/mnest4/Cargo.toml', 'harness/mnest4/src/lib.rs', 'harness/mnest5/Cargo.toml', 'harness/mnest5/src/lib.rs', 'harness/mnest6/Cargo.toml', 'harness/mnest6/src/lib.rs', 'harness/mnest7/Cargo.toml', 'harness/mnest7/src/lib.rs', 'harness/mnest8/Cargo.toml', 'harness/mnest8/src/lib.rs', 'harness/mnest9/Cargo.toml', 'harness/mnest9/src/lib.rs', 'harness/mtop0/Cargo.toml', 'harness/mtop0/src/lib.rs', 'harness/mtop1/Cargo.toml', 'harness/mtop1/src/lib.rs', 'harness/mtop10/Cargo.toml', 'harness/mtop10/src/lib.rs', 'harness/mtop11/Cargo.toml', 'harness/mtop11/src/lib.rs', 'harness/mtop12/Cargo.toml', 'harness/mtop12/src/lib.rs', 'harness/mtop13/Cargo.toml', 'harness/mtop13/src/lib.rs', 'harness/mtop14/Cargo.toml', 'harness/mtop14/src/lib.rs', 'harness/mtop15/Cargo.toml', 'harness/mtop15/src/lib.rs', 'harness/mtop16/Cargo.toml', 'harness/mtop16/src/lib.rs', 'harness/mtop17/Cargo.toml', 'harness/mtop17/src/lib.rs', 'harness/mtop18/Cargo.toml', 'harness/mtop18/src/lib.rs', 'harness/mtop19/Cargo.toml', 'harness/mtop19/src/lib.rs', 'harness/mtop2/Cargo.toml', 'harness/mtop2/src/lib.rs', 'harness/mtop3/Cargo.toml', 'harness/mtop3/src/lib.rs', 'harness/mtop4/Cargo.toml', 'harness/mtop4/src/lib.rs', 'harness/mtop5/Cargo.toml', 'harness/mtop5/src/lib.rs', 'harness/mtop6/Cargo.toml', 'harness/mtop6/src/lib.rs', 'harness/mtop7/Cargo.toml', 'harness/mtop7/src/lib.rs', 'harness/mtop8/Cargo.toml', 'harness/mtop8/src/lib.rs', 'harness/mtop9/Cargo.toml', 'harness/mtop9/src/lib.rs', 'harness/snest0/Cargo.toml', 'harness/snest0/src/lib.rs', 'harness/snest1/Cargo.toml', 'harness/snest1/src/lib.rs', 'harness/snest10/Cargo.toml', 'harness/snest10/src/lib.rs', 'harness/snest11/Cargo.toml', 'harness/snest11/src/lib.rs', 'harness/snest12/Cargo.toml', 'harness/snest12/src/lib.rs', 'harness/snest13/Cargo.toml', 'harness/snest13/src/lib.rs', 'harness/snest14/Cargo.toml', 'harness/snest14/src/lib.rs', 'harness/snest15/Cargo.toml', 'harness/snest15/src/lib.rs', 'harness/snest16/Cargo.toml', 'harness/snest16/src/lib.rs', 'harness/snest2/Cargo.toml', 'harness/snest2/src/lib.rs', 'harness/snest3/Cargo.toml', 'harness/snest3/src/lib.rs', 'harness/snest4/Cargo.toml', 'harness/snest4/src/lib.rs', 'harness/snest5/Cargo.toml', 'harness/snest5/src/lib.rs', 'harness/snest6/Cargo.toml', 'harness/snest6/src/lib.rs', 'harness/snest7/Cargo.toml', 'harness/snest7/src/lib.rs', 'harness/snest8/Cargo.toml', 'harness/snest8/src/lib.rs', 'harness/snest9/Cargo.toml', 'harness/snest9/src/lib.rs', 'harness/src/main.rs', 'harness/stop0/Cargo.toml', 'harness/stop0/src/lib.rs', 'harness/stop1/Cargo.toml', 'harness/stop1/src/lib.rs', 'harness/stop10/Cargo.toml', 'harness/stop10/src/lib.rs', 'harness/stop11/Cargo.toml', 'harness/stop11/src/lib.rs', 'harness/stop12/Cargo.toml', 'harness/stop12/src/lib.rs', 'harness/stop13/Cargo.toml', 'harness/stop13/src/lib.rs', 'harness/stop14/Cargo.toml', 'harness/stop14/src/lib.rs', 'harness/stop15/Cargo.toml', 'harness/stop15/src/lib.rs', 'harness/stop16/Cargo.toml', 'harness/stop16/src/lib.rs', 'harness/stop2/Cargo.toml', 'harness/stop2/src/lib.rs', 'harness/stop3/Cargo.toml', 'harness/stop3/src/lib.rs', 'harness/stop4/Cargo.toml', 'harness/stop4/src/lib.rs', 'harness/stop5/Cargo.toml', 'harness/stop5/src/lib.rs', 'harness/stop6/Cargo.toml', 'harness/stop6/src/lib.rs', 'harness/stop7/Cargo.toml', 'harness/stop7/src/lib.rs', 'harness/stop8/Cargo.toml', 'harness/stop8/src/lib.rs', 'harness/stop9/Cargo.toml', 'harness/stop9/src/lib.rs', 'harness/vals/Cargo.toml', 'harness/vals/src/lib.rs', 'offline.log', 'records.json', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(maxsplit=1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_replay_and_controls(self):
        out = subprocess.run([sys.executable, str(PACKET / "verify.py")], capture_output=True, text=True, check=True).stdout
        self.assertIn(out.strip(), (PACKET / "offline.log").read_text())

    def test_windows_are_dependency_code(self):
        records = {r["start"]: r for r in json.loads((PACKET / "records.json").read_text())["records"]}
        mine = [w for w in load_registry(ROOT)["windows"] if w["source"]["path"].startswith(PACKET.relative_to(ROOT).as_posix() + "/")]
        self.assertTrue(mine)
        for w in mine:
            self.assertEqual((w["component"], w["dependency"]), ("foundation", "vendored-crates"))
            self.assertEqual(w["end"], records[w["start"]]["end"])


if __name__ == "__main__":
    unittest.main()
