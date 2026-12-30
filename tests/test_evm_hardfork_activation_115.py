import json
import subprocess
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research" / "work-items" / "RE-009-node115-evm-hardfork-activation"
BIN = REPO / "artifacts" / "node" / "115" / "hl-node"


class TestEvmHardforkActivation115(unittest.TestCase):
    def test_manifest_sha256(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-node115-evm-hardfork-activation/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['Cargo.lock', 'Cargo.toml', 'README.md', 'build.sh', 'controls.py', 'match.json', 'match.py', 'offline.log', 'rebuilt.bin', 'src/main.rs'])
        res = subprocess.run(["sha256sum", "-c", "MANIFEST.sha256"], cwd=PACKET,
                             capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)

    @unittest.skipUnless(BIN.exists(), "captured binary not present")
    def test_verify_static(self) -> None:
        res = subprocess.run([sys.executable, "-B", str(PACKET / "match.py"), "--verify"], cwd=REPO,
                             capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)
        self.assertIn("unmasked equal True, relocations bound 2/2", res.stdout)
        self.assertIn(res.stdout, (PACKET / "offline.log").read_text())

    def test_log_records_object_and_controls(self) -> None:
        log = (PACKET / "offline.log").read_text()
        self.assertIn("equals rebuilt.bin and named relocations: True", log)
        self.assertIn("control unmodified: target 301 B, rebuilt sizes [301], match True", log)
        self.assertIn("control plain-condition-map: target 301 B, rebuilt sizes [293], match False", log)
        self.assertIn("control plain-map-is-some-and: target 301 B, rebuilt sizes [301], match False", log)

    def test_registered_windows(self) -> None:
        recs = json.loads((PACKET / "match.json").read_text())["records"]
        self.assertEqual(len(recs), 8)
        shard = json.loads((REPO / "research" / "byte-windows" / "storage-p01-rebuilds.json").read_text())
        wins = dict((w["id"], w) for w in shard["windows"])
        for rec in recs:
            w = wins["node115-p01-hardfork-activation-" + format(rec["start"], "x")]
            self.assertEqual((w["start"], w["end"], w["target_body_sha256"], w["component"], w["dependency"]),
                             (rec["start"], rec["end"], rec["target_body_sha256"], "evm", "vendored-crates"))

if __name__ == "__main__":
    unittest.main()
