import json
import subprocess
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research" / "work-items" / "RE-009-node115-file-utils"
BIN = REPO / "artifacts" / "node" / "115" / "hl-node"


class TestFileUtils115(unittest.TestCase):
    def test_manifest_sha256(self) -> None:
        res = subprocess.run(["sha256sum", "-c", "MANIFEST.sha256"], cwd=PACKET,
                             capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)

    @unittest.skipUnless(BIN.exists(), "captured binary not present")
    def test_verify_static(self) -> None:
        res = subprocess.run([sys.executable, "-B", str(PACKET / "match.py"), "--verify"], cwd=REPO,
                             capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)
        self.assertIn("match.json reproduces: True", res.stdout)
        log = (PACKET / "offline.log").read_text(encoding='utf-8')
        self.assertIn(res.stdout, log)

    def test_log_records_fresh_object_and_controls(self) -> None:
        log = (PACKET / "offline.log").read_text(encoding='utf-8')
        self.assertEqual(log.count("equals rebuilt.bin and named relocations: True"), 6)
        controls = log.split("control no-rmp-helper")[1].split("control ")[0]
        self.assertIn("read_typed::<map overlay>: target 830 B, rebuilt sizes [933, 974], match False", controls)

    def test_registered_windows(self) -> None:
        records = json.loads((PACKET / "match.json").read_text(encoding='utf-8'))["records"]
        shard = json.loads((REPO / "research" / "byte-windows" / "fp-foundation.json").read_text(encoding='utf-8'))
        wins = {w["start"]: w for w in shard["windows"] if w["id"].startswith("node115-fp-file-utils-")}
        self.assertTrue(all(r["unmasked_equal"] for r in records))
        registered = [r for r in records if "closure" not in r["name"]]
        self.assertEqual(sorted(wins), [r["start"] for r in registered])
        for r in registered:
            w = wins[r["start"]]
            self.assertEqual((w["end"], w["target_body_sha256"], w["component"]),
                             (r["end"], r["target_body_sha256"], "foundation"))


if __name__ == "__main__":
    unittest.main()
