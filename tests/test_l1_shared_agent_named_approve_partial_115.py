"""RE-010 issue 3914: node 115 named-agent approval write 0x3be7200 rebuild is PARTIAL (390/397 instructions after rsp masking)."""
import hashlib
import json
from pathlib import Path
from shutil import which
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-agent-named-approve-partial"
EXPECTED = dict(identical=290, instructions=397, rebuild_bytes=1898, stack_masked_identical=390, target_bytes=1942,
                rebuild_frame="sub rsp, 0x108", target_frame="sub rsp, 0x128")


class AgentNamedApprovePartial115Tests(unittest.TestCase):
    def test_packet_replays(self):
        if which("cargo") is None or not (ROOT / "artifacts/node/115/hl-node").exists():
            self.skipTest("cargo or the node 115 artifact is unavailable")
        result = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), "--self-test"],
                                cwd=ROOT, check=True, capture_output=True, text=True)
        self.assertEqual(result.stderr.count(f"rejected {EXPECTED['rebuild_bytes']} byte mutations"), 2)
        lines = result.stdout.strip().splitlines()
        self.assertTrue(lines[0].startswith("behavior ok"))
        self.assertEqual(json.loads(lines[-1]), EXPECTED)

    def test_records_are_partial(self):
        records = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(records["status"], "partial")
        self.assertEqual(records["comparison"], EXPECTED)
        self.assertEqual((records["fde"]["start"], records["fde"]["end"]), (0x3be7200, 0x3be7996))
        self.assertEqual([r["index"] for r in records["stack_masked_residue"]], [21, 22, 23, 316, 333, 334, 380])
        self.assertEqual((records["calls"], records["distinct_callee_pairs"]), (26, 18))

    def test_manifest_binds_packet(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-010-node115-agent-named-approve-partial/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['../RE-010-node115-agent-approve-partial/call-sites/approval_links.py', '../RE-010-node115-agent-approve-partial/call-sites/check_fresh.py', '../RE-010-node115-agent-approve-partial/call-sites/linked_calls.py', 'README.md', 'body.bin', 'offline.log', 'probe/Cargo.lock', 'probe/Cargo.toml', 'probe/found/Cargo.toml', 'probe/found/src/lib.rs', 'probe/src/main.rs', 'records.json', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_not_registered(self):
        sys.path.insert(0, str(ROOT / "tools"))
        from byte_progress import load_registry
        reg = load_registry(ROOT)
        self.assertFalse([w for w in reg["windows"] if w.get("target") == "node115"
                          and w["start"] < 0x3be7996 and w["end"] > 0x3be7200])


if __name__ == "__main__":
    unittest.main()
