import json
import subprocess
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research" / "work-items" / "RE-009-node115-openssl-ssl-error-drop"
BIN = REPO / "artifacts" / "node" / "115" / "hl-node"
EXTENTS = [(0x230AEA0, 0x230AEC6)]


class TestOpensslSslErrorDrop115(unittest.TestCase):
    def test_manifest_sha256(self) -> None:
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()}, {'build.sh', 'Cargo.lock', 'Cargo.toml', 'controls.py', 'match.json', 'match.py', 'offline.log', 'README.md', 'rebuilt.bin', 'src/main.rs'})
        res = subprocess.run(["sha256sum", "-c", "MANIFEST.sha256"], cwd=PACKET,
                             capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)

    @unittest.skipUnless(BIN.exists(), "captured binary not present")
    def test_verify_static(self) -> None:
        res = subprocess.run([sys.executable, "-B", str(PACKET / "match.py"), "--verify"], cwd=REPO,
                             capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)
        self.assertEqual(res.stdout.count("unmasked equal True"), 1)
        log_lines = (PACKET / "offline.log").read_text().splitlines()
        out_lines = res.stdout.splitlines()
        self.assertTrue(out_lines)
        self.assertTrue(any(log_lines[i:i + len(out_lines)] == out_lines for i in range(len(log_lines) - len(out_lines) + 1)))

    def test_log_records_object_and_controls(self) -> None:
        log = (PACKET / "offline.log").read_text()
        self.assertEqual(log.count("equals rebuilt.bin and named relocations: True"), 1)
        self.assertIn("control unmodified: 0x230aea0 [38]/1", log)
        self.assertIn("control no-io-error-vtable: 0x230aea0 [42]/0", log)
        self.assertIn("control no-second-ssl-error-user: 0x230aea0 []/0", log)

    def test_registered_windows(self) -> None:
        recs = json.loads((PACKET / "match.json").read_text())["records"]
        shard = json.loads((REPO / "research" / "byte-windows" / "storage-p01-rebuilds.json").read_text())
        wins = dict((w["start"], w) for w in shard["windows"] if w["id"].startswith("node115-p01-openssl-ssl-error-drop-"))
        self.assertEqual(sorted(wins), sorted(s for s, _ in EXTENTS))
        for rec in recs:
            w = wins[rec["start"]]
            self.assertEqual((w["end"], w["target_body_sha256"], w["component"]),
                             (rec["end"], rec["target_body_sha256"], "foundation"))
            self.assertEqual(w["dependency"], "rust-core")
            self.assertTrue(rec["unmasked_equal"])


if __name__ == "__main__":
    unittest.main()
