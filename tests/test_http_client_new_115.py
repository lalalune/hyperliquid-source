import json
import subprocess
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research" / "work-items" / "RE-009-node115-http-client-new"
BIN = REPO / "artifacts" / "node" / "115" / "hl-node"


class TestHttpClientNew115(unittest.TestCase):
    def test_manifest_sha256(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-node115-http-client-new/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'build.sh', 'controls.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/hyper-fork.patch', 'harness/src/lib.rs', 'harness/src/main.rs', 'match.json', 'match.py', 'offline.log', 'rebuilt.bin'])
        res = subprocess.run(["sha256sum", "-c", "MANIFEST.sha256"], cwd=PACKET,
                             capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)

    @unittest.skipUnless(BIN.exists(), "captured binary not present")
    def test_verify_static(self) -> None:
        res = subprocess.run([sys.executable, "-B", str(PACKET / "match.py"), "--verify"], cwd=REPO,
                             capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)
        self.assertIn("unmasked equal True, relocations bound 12/17", res.stdout)
        self.assertIn(res.stdout, (PACKET / "offline.log").read_text())

    def test_log_records_object_and_controls(self) -> None:
        log = (PACKET / "offline.log").read_text()
        self.assertIn("equals rebuilt.bin and named relocations: True", log)
        self.assertIn("control unmodified: target 774 B, rebuilt sizes [774], match True", log)
        self.assertIn("control no-set-host: target 774 B, rebuilt sizes [774], match False", log)
        self.assertIn("control no-https-only: target 774 B, rebuilt sizes [774], match False", log)

    def test_registered_window(self) -> None:
        rec = json.loads((PACKET / "match.json").read_text())["records"][0]
        shard = json.loads((REPO / "research" / "byte-windows" / "storage-p01-rebuilds.json").read_text())
        wins = [w for w in shard["windows"] if w["id"] == "node115-p01-http-client-new-15a02d0"]
        self.assertEqual(len(wins), 1)
        self.assertEqual((wins[0]["start"], wins[0]["end"], wins[0]["target_body_sha256"], wins[0]["component"]),
                         (0x15A02D0, 0x15A05D6, rec["target_body_sha256"], "foundation"))


if __name__ == "__main__":
    unittest.main()
