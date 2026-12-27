import json
import subprocess
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research" / "work-items" / "RE-009-node115-debug-forwarders"
BIN = REPO / "artifacts" / "node" / "115" / "hl-node"


class TestDebugForwarders115(unittest.TestCase):
    def test_manifest_sha256(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-node115-debug-forwarders/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['Cargo.lock', 'Cargo.toml', 'README.md', 'build.sh', 'controls.py', 'match.json', 'match.py', 'offline.log', 'rebuilt.bin', 'src/main.rs'])
        res = subprocess.run(["sha256sum", "-c", "MANIFEST.sha256"], cwd=PACKET,
                             capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)

    @unittest.skipUnless(BIN.exists(), "captured binary not present")
    def test_verify_static(self) -> None:
        res = subprocess.run([sys.executable, "-B", str(PACKET / "match.py"), "--verify"], cwd=REPO,
                             capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)
        self.assertEqual(res.stdout.count("unmasked equal True"), 5)
        self.assertNotIn("UNBOUND", res.stdout)
        self.assertIn(res.stdout, (PACKET / "offline.log").read_text())

    def test_log_records_object_and_controls(self) -> None:
        log = (PACKET / "offline.log").read_text()
        self.assertEqual(log.count("equals rebuilt.bin and named relocations: True"), 5)
        self.assertIn("control two-reference-date: <&&&NaiveDate as Debug>::fmt 0x2c7cb90 match False", log)
        self.assertIn("control side-buy-sell: <&Side as Debug>::fmt 0x3d52570 match False", log)

    def test_registered_windows(self) -> None:
        records = json.loads((PACKET / "match.json").read_text())["records"]
        shard = json.loads((REPO / "research" / "byte-windows" / "storage-p01-rebuilds.json").read_text())
        wins = dict((w["start"], w) for w in shard["windows"] if w["id"].startswith("node115-p01-debug-forwarders-"))
        self.assertEqual(sorted(wins), sorted(r["start"] for r in records))
        for r in records:
            w = wins[r["start"]]
            self.assertEqual((w["end"], w["target_body_sha256"]), (r["end"], r["target_body_sha256"]))
            want = ("assets", None) if "Side" in r["name"] else ("foundation", "rust-core")
            self.assertEqual((w["component"], w.get("dependency")), want)

if __name__ == "__main__":
    unittest.main()
