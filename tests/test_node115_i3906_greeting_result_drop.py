"""Verify the RE-012-i3906-greeting-result-drop packet against node #115."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-012-i3906-greeting-result-drop"
SHARD = ROOT / "research/byte-windows/i3906-greeting-result-drop.json"


class TestGreetingResultDrop(unittest.TestCase):
    def test_census_verify_and_corruption_controls(self):
        proc = subprocess.run([sys.executable, str(PKT / "census.py"), "--verify"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("verified 1 windows 267 bytes", proc.stdout)

    def test_manifest_lockfile_and_shard(self):
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in (PKT / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines() if line.strip()}, {'bodies.bin', 'build.sh', 'callees.py', 'census.json', 'census.py', 'offline.log', 'plan.json', 'probe/base/Cargo.toml', 'probe/base/src/lib.rs', 'probe/base/src/metrics.rs', 'probe/base/src/records.rs', 'probe/Cargo.lock', 'probe/Cargo.toml', 'probe/decode/Cargo.toml', 'probe/decode/src/lib.rs', 'probe/hl/Cargo.toml', 'probe/hl/src/main.rs', 'probe/node/Cargo.toml', 'probe/node/src/connections.rs', 'probe/node/src/lib.rs', 'probe/node/src/others.rs', 'README.md'})
        for line in (PKT / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines():
            digest, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PKT / name).read_bytes()).hexdigest(), digest, name)
        self.assertNotIn("registry+", (PKT / "probe/Cargo.lock").read_text(encoding="utf-8"))
        shard = json.loads(SHARD.read_text(encoding="utf-8"))
        doc = json.loads((PKT / "census.json").read_text(encoding="utf-8"))
        self.assertEqual([w["start"] for w in shard["windows"]], [0x26AA030])
        self.assertEqual([w["start"] for w in doc["windows"]], [0x26AA030])
        w = shard["windows"][0]
        self.assertEqual((w["component"], w["dependency"], w["end"]), ("transport", "rust-core", 0x26AA13B))

    def test_only_the_result_drop_is_credited(self):
        doc = json.loads((PKT / "census.json").read_text(encoding="utf-8"))
        for w in doc["windows"]:
            self.assertRegex(w["symbol"], r"^core::ptr::drop_in_place<core::result::Result<decode::message::Message, ?bincode_fork::error::DecodeError>>")


if __name__ == "__main__":
    unittest.main()
