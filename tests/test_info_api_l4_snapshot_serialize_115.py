"""Recorded comparison for the node 115 L4 snapshot row and book encoders."""
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from packet_files import packet_row  # noqa: E402
from byte_progress import load_registry  # noqa: E402

PACKET = ROOT / "research/work-items/RE-006-i3921-l4-snapshot-serialize"


class InfoApiL4SnapshotSerializeTest(unittest.TestCase):
    def test_recorded_bodies_and_negative_controls(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), "--self-test"],
                             cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("9 negative controls rejected", run.stdout)
        self.assertEqual(run.stdout.count("stride: sequence"), 6)
        self.assertIn("PASS: 19 FDEs, 9210 B compared, 8514 raw-equal, 784 relocation bytes", run.stdout)

    def test_registered_windows_use_this_packet(self):
        rows = {r["start"]: r for r in load_registry(ROOT)["windows"]}
        own = str((PACKET / "records.json").relative_to(ROOT))
        for i, record in enumerate(json.loads((PACKET / "records.json").read_text())["records"]):
            row = rows[record["start"]]
            first = 0x22B8590 <= record["start"] < 0x22B9C00
            self.assertEqual(row["id"], "node115-info-api-i3921-l4-%x" % record["start"])
            self.assertEqual((row["end"], row["component"], row.get("dependency")),
                             (record["end"], "info-api" if first else "foundation",
                              None if first else "vendored-crates"))
            self.assertEqual(row["target_body_sha256"], record["target_sha256"])
            row = packet_row(row, PACKET.name)
            self.assertEqual(row["source"]["offset"], record["source_offset"])
            if row["evidence"] != own:
                self.assertIn(row["id"], (ROOT / row["evidence"]).read_text())
            else:
                self.assertEqual(row["relocations"]["pointer"], ["records", i, "relocations"])


if __name__ == "__main__":
    unittest.main()
