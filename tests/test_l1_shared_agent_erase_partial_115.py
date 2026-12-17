"""RE-010 #3914: node #115 agent erase 0x3be79a0 rebuild is PARTIAL: same size, 25 relocation fields bound, 10 bytes differ."""
import json
from pathlib import Path
from shutil import which
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-agent-erase-partial"


class AgentErasePartial115Tests(unittest.TestCase):
    def test_packet_replays(self):
        if which("cargo") is None or not (ROOT / "artifacts/node/115/hl-node").exists():
            self.skipTest("cargo or the node #115 artifact is unavailable")
        out = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], cwd=ROOT,
                             check=True, capture_output=True, text=True).stdout
        self.assertEqual(json.loads(out.strip().splitlines()[-1]), [1241, 1131, 1141])

    def test_records_are_partial(self):
        records = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(records["status"], "partial")
        self.assertEqual(len(records["relocations"]), 25)
        self.assertFalse(records["comparison"]["relocation_qualified"])
        self.assertEqual(len(records["comparison"]["non_relocation_difference_offsets"]), 10)
        self.assertEqual((records["fde"]["start"], records["fde"]["end"]), (0x3be79a0, 0x3be7e79))

    def test_not_registered(self):
        sys.path.insert(0, str(ROOT / "tools"))
        from byte_progress import load_registry
        reg = load_registry(ROOT)
        # This build is only partial. RE-010-node115-agent-erase-identity later matched the whole function;
        # the registry may hold that window, never this packet's body.
        rows = [w for w in reg["windows"] if w.get("target") == "node115"
                and w["start"] < 0x3be7e79 and w["end"] > 0x3be79a0]
        self.assertEqual([(w["start"], w["end"]) for w in rows], [(0x3be79a0, 0x3be7e79)])
        self.assertIn("/RE-010-node115-agent-erase-identity/", rows[0]["source"]["path"])
        self.assertFalse([w["id"] for w in reg["windows"]
                          if "/RE-010-node115-agent-erase-partial/" in w["source"]["path"] + w["evidence"]])


if __name__ == "__main__":
    unittest.main()
