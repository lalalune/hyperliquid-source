"""Verify the RE-011-i3906-revm-timeout-inspector-frames packet against node 115."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-011-i3906-revm-timeout-inspector-frames"
SHARD = ROOT / "research/byte-windows/i3906-revm-timeout-inspector.json"
STARTS = [0x22D8EB0, 0x22D94A0]


class TestRevmTimeoutInspectorFrames(unittest.TestCase):
    def test_census_verify_and_corruption_controls(self):
        proc = subprocess.run([sys.executable, str(PKT / "census.py"), "--verify"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("verified 2 windows 787 bytes 686 raw-equal", proc.stdout)

    def test_manifest_and_shard(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-i3906-revm-timeout-inspector-frames/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'build.sh', 'callees.py', 'census.json', 'census.py', 'offline.log', 'plan.json', 'probe/Cargo.lock', 'probe/Cargo.toml', 'probe/src/main.rs'])
        for line in (PKT / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines():
            digest, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PKT / name).read_bytes()).hexdigest(), digest, name)
        shard = json.loads(SHARD.read_text(encoding="utf-8"))
        doc = json.loads((PKT / "census.json").read_text(encoding="utf-8"))
        self.assertEqual([w["start"] for w in shard["windows"]], STARTS)
        self.assertEqual([w["start"] for w in doc["windows"]], STARTS)
        self.assertEqual([w["end"] for w in shard["windows"]], [0x22D906E, 0x22D95F5])
        for w in shard["windows"]:
            self.assertEqual((w["component"], w["dependency"]), ("evm", "vendored-crates"))

    def test_only_the_two_frame_hooks_are_credited(self):
        doc = json.loads((PKT / "census.json").read_text(encoding="utf-8"))
        names = [w["symbol"].rsplit("::h", 1)[0] for w in doc["windows"]]
        self.assertEqual(names, ["revm_inspector::handler::frame_start", "revm_inspector::handler::frame_end"])


if __name__ == "__main__":
    unittest.main()
