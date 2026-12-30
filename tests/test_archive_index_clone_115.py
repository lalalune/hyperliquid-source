import json
import subprocess
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research" / "work-items" / "RE-009-node115-archive-index-clone"
BIN = REPO / "artifacts" / "node" / "115" / "hl-node"


class TestArchiveIndexClone115(unittest.TestCase):
    def test_manifest_sha256(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-node115-archive-index-clone/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['Cargo.lock', 'Cargo.toml', 'README.md', 'build.sh', 'controls.py', 'match.json', 'match.py', 'offline.log', 'probe.rs', 'projection.rs', 'rebuilt.bin', 'rocks-sys/Cargo.toml', 'rocks-sys/build.rs', 'rocks-sys/src/lib.rs'])
        res = subprocess.run(["sha256sum", "-c", "MANIFEST.sha256"], cwd=PACKET,
                             capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)

    @unittest.skipUnless(BIN.exists(), "captured binary not present")
    def test_verify_static(self) -> None:
        res = subprocess.run([sys.executable, "-B", str(PACKET / "match.py"), "--verify"], cwd=REPO,
                             capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)
        self.assertIn("507 B, raw equal 455, masked 52, unmasked equal True, relocations bound 13/13", res.stdout)
        self.assertIn(res.stdout, (PACKET / "offline.log").read_text())

    def test_log_records_object_and_controls(self) -> None:
        log = (PACKET / "offline.log").read_text()
        self.assertIn("equals rebuilt.bin and named relocations: True", log)
        self.assertIn("control clone-vs-0x232e7d0: target 537 B, rebuilt sizes [507], match False", log)
        self.assertIn("control readers-vs-0x232e7d0: target 537 B, rebuilt sizes [537], match True", log)
        self.assertIn("control clone-vs-0x232ae70: target 507 B, rebuilt sizes [507], match True", log)

    def test_registered_window(self) -> None:
        rec = json.loads((PACKET / "match.json").read_text())["records"][0]
        shard = json.loads((REPO / "research" / "byte-windows" / "storage-archive-index-clone.json").read_text())
        wins = [w for w in shard["windows"] if w["id"] == "node115-storage-archive-index-clone-232ae70"]
        self.assertEqual(len(wins), 1)
        self.assertEqual((wins[0]["start"], wins[0]["end"], wins[0]["target_body_sha256"], wins[0]["component"]),
                         (0x232AE70, 0x232B06B, rec["target_body_sha256"], "storage"))


if __name__ == "__main__":
    unittest.main()
