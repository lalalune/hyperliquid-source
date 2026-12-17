"""RE-010 #3914: node #115 agent expiry sweep 0x3be8660 rebuild is PARTIAL: same size, equal up to an rbp/r13 swap."""
import json
from pathlib import Path
from shutil import which
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-agent-expiry-partial"
EXPECTED = dict(identical=152, instructions=160, other=0, rebuild_bytes=804, register_swap_only=8, target_bytes=804)


class AgentExpiryPartial115Tests(unittest.TestCase):
    def test_packet_replays(self):
        if which("cargo") is None or not (ROOT / "artifacts/node/115/hl-node").exists():
            self.skipTest("cargo or the node #115 artifact is unavailable")
        out = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], cwd=ROOT,
                             check=True, capture_output=True, text=True).stdout
        self.assertEqual(json.loads(out.strip().splitlines()[-1]), EXPECTED)

    def test_records_are_partial(self):
        records = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(records["status"], "partial")
        self.assertEqual(records["comparison"], EXPECTED)
        self.assertEqual(records["register_swap"], ["rbp", "r13"])
        self.assertEqual((records["fde"]["start"], records["fde"]["end"]), (0x3be8660, 0x3be8984))

    def test_manifest_binds_packet(self):
        import hashlib
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_not_registered(self):
        sys.path.insert(0, str(ROOT / "tools"))
        from byte_progress import load_registry
        reg = load_registry(ROOT)
        self.assertFalse([w for w in reg["windows"] if w.get("target") == "node115"
                          and w["start"] < 0x3be8984 and w["end"] > 0x3be8660])


if __name__ == "__main__":
    unittest.main()
