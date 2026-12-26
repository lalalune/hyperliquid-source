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
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()}, {'Cargo.lock', 'Cargo.toml', 'README.md', 'app/Cargo.toml', 'app/src/main.rs', 'base/Cargo.toml', 'base/src/build_mode.rs', 'base/src/fu.rs', 'base/src/lib.rs', 'base/src/limited.rs', 'base/src/others.rs', 'base/src/reads.rs', 'base/src/shell.rs', 'base/src/static_config.rs', 'build.sh', 'controls.py', 'match.json', 'match.py', 'offline.log', 'rebuilt.bin'})
        res = subprocess.run(["sha256sum", "-c", "MANIFEST.sha256"], cwd=PACKET,
                             capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)

    @unittest.skipUnless(BIN.exists(), "captured binary not present")
    def test_verify_static(self) -> None:
        res = subprocess.run([sys.executable, "-B", str(PACKET / "match.py"), "--verify"], cwd=REPO,
                             capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)
        self.assertIn("match.json reproduces: True", res.stdout)
        log = (PACKET / "offline.log").read_text()
        log_lines = log.splitlines()
        out_lines = res.stdout.splitlines()
        self.assertTrue(out_lines)
        self.assertTrue(any(log_lines[i:i + len(out_lines)] == out_lines for i in range(len(log_lines) - len(out_lines) + 1)))

    def test_log_records_fresh_object_and_controls(self) -> None:
        log = (PACKET / "offline.log").read_text()
        self.assertEqual(log.count("equals rebuilt.bin and named relocations: True"), 6)
        controls = log.split("control no-rmp-helper")[1].split("control ")[0]
        self.assertIn("read_typed::<map overlay>: target 830 B, rebuilt sizes [933, 974], match False", controls)

    def test_registered_windows(self) -> None:
        records = json.loads((PACKET / "match.json").read_text())["records"]
        shard = json.loads((REPO / "research" / "byte-windows" / "fp-foundation.json").read_text())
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
