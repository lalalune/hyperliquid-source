"""RE-007 #3916: the shared Error's unwrap Debug vtable 0x6479d10 equals its rebuilt one; the align8 control and altered bytes are refused."""
import hashlib
import json
import struct
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-007-i3916-risk-error-vtable"
sys.path.insert(0, str(PACKET))
import vt  # noqa: E402


class RiskErrorVtable115(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-007-i3916-risk-error-vtable/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'crate/Cargo.lock', 'crate/Cargo.toml', 'crate/src/lib.rs', 'crate/src/tags.rs', 'offline.log', 'ours.json', 'rebuild.log', 'records.json', 'vt.py', 'vtable.bin'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_replay(self):
        done = subprocess.run([sys.executable, str(PACKET / "vt.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual(done.stdout, (PACKET / "offline.log").read_text().split("\n", 1)[1])

    def test_shard(self):
        shard = json.loads((ROOT / "research/data-windows/fp-risk-error-vtable.json").read_text())["data_windows"]
        self.assertEqual([(w["address"], w["size"], w["component"]) for w in shard], [(0x6479D10, 32, "risk")])
        self.assertEqual(hashlib.sha256((PACKET / "vtable.bin").read_bytes()).hexdigest(), shard[0]["source"]["body_sha256"])

    def test_data_windows_load(self):
        sys.path.insert(0, str(ROOT / "tools"))
        import byte_progress
        components = json.loads((ROOT / "research/components.json").read_text())["components"]
        coverage = byte_progress.load_coverage(ROOT, "research/byte-windows.json", components)
        mine = [r for r in coverage["data_windows"] if r["id"] == "node115-risk-error-unwrap-debug-6479d10"]
        self.assertEqual(len(mine), 1)
        self.assertTrue(mine[0]["raw_equal"])
        self.assertEqual(mine[0]["relocation_bytes"], 16)

    def test_altered_refused(self):
        ours = json.loads((PACKET / "ours.json").read_text())["default"]
        node = vt.Node()
        self.assertTrue(vt.compare(node, ours, []))
        bad = json.loads(json.dumps(ours))
        b = bytearray(bytes.fromhex(bad["vtable"]["bytes"]))
        b[8:16] = struct.pack("<Q", 104)
        bad["vtable"]["bytes"] = b.hex()
        self.assertFalse(vt.compare(node, bad, []))
        bad = json.loads(json.dumps(ours))
        body = bytearray(bytes.fromhex(bad["fmt"]["body"]))
        body[0] ^= 1
        bad["fmt"]["body"] = body.hex()
        self.assertFalse(vt.compare(node, bad, []))
        bad = json.loads(json.dumps(ours))
        bad["vtable"]["relocations"] = bad["vtable"]["relocations"][:1]
        self.assertFalse(vt.compare(node, bad, []))
        self.assertFalse(vt.compare(node, json.loads((PACKET / "ours.json").read_text())["align8"], []))


if __name__ == "__main__":
    unittest.main()
