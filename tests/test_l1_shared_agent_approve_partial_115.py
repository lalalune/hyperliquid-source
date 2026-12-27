"""RE-010 issue 3914: node 115 primary-agent approval write 0x3be8990 rebuild is PARTIAL (same size, two tag tests differ)."""
import hashlib
import json
from pathlib import Path
from shutil import which
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-agent-approve-partial"
sys.path.insert(0, str(ROOT / "tools"))
from packet_files import as_registered  # noqa: E402
EXPECTED = dict(identical=226, instructions=230, other=4, rebuild_bytes=1073, target_bytes=1073)


class AgentApprovePartial115Tests(unittest.TestCase):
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
        self.assertEqual((records["fde"]["start"], records["fde"]["end"]), (0x3be8990, 0x3be8dc1))
        self.assertEqual([r["index"] for r in records["residue"]], [76, 77, 114, 115])
        self.assertEqual(records["distinct_callee_pairs"], 10)

    def test_manifest_binds_packet(self):
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()), ['README.md', 'body.bin', 'call-sites/approval_links.py', 'call-sites/check_fresh.py', 'call-sites/linked_calls.py', 'offline.log', 'probe/Cargo.lock', 'probe/Cargo.toml', 'probe/found/Cargo.toml', 'probe/found/src/lib.rs', 'probe/src/main.rs', 'records.json', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_only_rebuilt_probe_registered(self):
        sys.path.insert(0, str(ROOT / "tools"))
        from byte_progress import load_registry
        spans = ((0x3be8990, 0x3be8dc1),)
        rows = [w for w in as_registered(load_registry(ROOT)["windows"], "RE-001-agent-approve-3be8990") if w.get("target") == "node115"
                and any(w["start"] < end and w["end"] > start for start, end in spans)]
        self.assertEqual(sorted((w["start"], w["end"]) for w in rows), list(spans))
        for row in rows:
            self.assertEqual(row["component"], "l1-shared")
            self.assertEqual(row["source"]["path"], "research/work-items/RE-001-agent-approve-3be8990/bodies.bin")
            self.assertEqual(row["evidence"], "research/work-items/RE-001-agent-approve-3be8990/census.json")


if __name__ == "__main__":
    unittest.main()
