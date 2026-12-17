"""RE-010 #3914: node #115 MainAgent / ExtraAgent pretty-JSON serializers rebuild is PARTIAL: same sizes, tag reload differs."""
import json
from pathlib import Path
from shutil import which
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-agent-json-serialize-partial"
EXPECTED = dict(
    ExtraAgent=dict(diff_lines=20, diff_lines_branch_labels_masked=16, rebuild_bytes=773, rebuild_insns=192,
                    target_bytes=773, target_insns=192),
    MainAgent=dict(diff_lines=57, diff_lines_branch_labels_masked=11, rebuild_bytes=709, rebuild_insns=174,
                   target_bytes=709, target_insns=173))
SPANS = ((0x3be9170, 0x3be9435), (0x3be99b0, 0x3be9cb5))


class AgentJsonSerializePartial115Tests(unittest.TestCase):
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
        spans = tuple((f["fde"]["start"], f["fde"]["end"]) for f in records["functions"].values())
        self.assertEqual(spans, SPANS)

    def test_manifest_binds_packet(self):
        import hashlib
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_only_rebuilt_probe_registered(self):
        sys.path.insert(0, str(ROOT / "tools"))
        from byte_progress import load_registry
        spans = SPANS
        rows = [w for w in load_registry(ROOT)["windows"] if w.get("target") == "node115"
                and any(w["start"] < end and w["end"] > start for start, end in spans)]
        self.assertEqual(sorted((w["start"], w["end"]) for w in rows), list(spans))
        for row in rows:
            self.assertEqual(row["component"], "l1-shared")
            self.assertEqual(row["source"]["path"], "research/work-items/RE-001-main-agent-json-3be9170/bodies.bin")
            self.assertEqual(row["evidence"], "research/work-items/RE-001-main-agent-json-3be9170/census.json")


if __name__ == "__main__":
    unittest.main()
