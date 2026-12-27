import json
import subprocess
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research" / "work-items" / "RE-009-node115-url-origin"
BIN = REPO / "artifacts" / "node" / "115" / "hl-node"


class TestUrlOrigin115(unittest.TestCase):
    def test_manifest_sha256(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-node115-url-origin/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['Cargo.lock', 'Cargo.toml', 'README.md', 'build.sh', 'controls.py', 'match.json', 'match.py', 'offline.log', 'rebuilt.bin', 'src/main.rs'])
        res = subprocess.run(["sha256sum", "-c", "MANIFEST.sha256"], cwd=PACKET,
                             capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)

    @unittest.skipUnless(BIN.exists(), "captured binary not present")
    def test_verify_static(self) -> None:
        res = subprocess.run([sys.executable, "-B", str(PACKET / "match.py"), "--verify"], cwd=REPO,
                             capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)
        self.assertIn("unmasked equal True, relocations bound 16/19", res.stdout)
        self.assertIn(res.stdout, (PACKET / "offline.log").read_text())

    def test_log_records_object_and_controls(self) -> None:
        log = (PACKET / "offline.log").read_text()
        self.assertIn("equals rebuilt.bin and named relocations: True", log)
        self.assertIn("control unmodified: target 681 B, rebuilt sizes [681], match True", log)
        self.assertIn("control write-unwrap: target 681 B, rebuilt sizes [747], match False", log)
        self.assertIn("control inline-never-direct-call: target 681 B, rebuilt sizes [678], match False", log)

    def test_registered_window(self) -> None:
        rec = json.loads((PACKET / "match.json").read_text())["records"][0]
        shard = json.loads((REPO / "research" / "byte-windows" / "storage-p01-rebuilds.json").read_text())
        wins = [w for w in shard["windows"] if w["id"] == "node115-p01-url-origin-15a05e0"]
        self.assertEqual(len(wins), 1)
        self.assertEqual((wins[0]["start"], wins[0]["end"], wins[0]["target_body_sha256"], wins[0]["component"]),
                         (0x15A05E0, 0x15A0889, rec["target_body_sha256"], "foundation"))


if __name__ == "__main__":
    unittest.main()
