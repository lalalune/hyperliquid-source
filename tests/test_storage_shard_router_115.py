"""RE-009: offline replay of the six matched #115 db_hub.rs:51 routers."""
import hashlib
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import load_registry  # noqa: E402

ITEMS = ROOT / "research/work-items"
PACKET = ITEMS / "RE-009-node115-storage-shard-router-byte-matches"
STARTS = [0x3d4c7c0, 0x3d4cbe0, 0x3d4d000, 0x57c58d0, 0x57c5cf0, 0x57c6110]


class StorageShardRouterTest(unittest.TestCase):
    def run_verifier(self, script):
        return subprocess.run([sys.executable, "-B", str(script)], cwd=ROOT,
                              capture_output=True, text=True, check=False)

    def test_replay_and_controls(self):
        result = self.run_verifier(PACKET / "verify_router.py")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("6/6 routers, 6336 bytes, 5562 raw equal, 5484 corruptions rejected",
                      result.stdout)

    def test_registered_windows_use_packet_evidence(self):
        registry = load_registry(ROOT)
        rows = [w for w in registry["windows"] if w["target"] == "node115" and w["start"] in STARTS]
        self.assertEqual(sorted(w["start"] for w in rows), STARTS)
        for row in rows:
            self.assertEqual((row["end"]-row["start"], row["component"]), (1056, "storage"))
            self.assertIn(PACKET.name, row["source"]["path"])
        for name in ("records.json", "rebuilt.hex"):
            path = PACKET / name
            self.assertEqual(registry["evidence_sha256"][str(path.relative_to(ROOT))],
                             hashlib.sha256(path.read_bytes()).hexdigest())

    def test_corrupt_stored_body_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            copy = Path(tmp) / PACKET.name
            copy.mkdir()
            for peer in ("RE-009-node115-db-router-construction", "RE-009-node115-db-shard-guards"):
                (copy.parent / peer).symlink_to(ITEMS / peer, target_is_directory=True)
            for name in ("verify_router.py", "records.json", "rebuilt.hex"):
                shutil.copy(PACKET / name, copy / name)
            text = (copy / "rebuilt.hex").read_text()
            (copy / "rebuilt.hex").write_text(("0" if text[0] != "0" else "1") + text[1:])
            result = self.run_verifier(copy / "verify_router.py")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("source body", result.stderr)


if __name__ == "__main__":
    unittest.main()
