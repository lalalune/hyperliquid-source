"""Recorded comparison for the node 115 jsonrpsee sync-method call_once shims."""
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import load_registry  # noqa: E402

PACKET = ROOT / "research/work-items/RE-016-i3921-jsonrpsee-sync-method-shims"


class JsonrpseeSyncMethodShimsTest(unittest.TestCase):
    def test_recorded_bodies_vtables_and_negative_controls(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), "--self-test"],
                             cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertEqual(run.stdout.count("call_mut and call"), 11)
        self.assertIn("8 negative controls rejected", run.stdout)
        self.assertIn("PASS: 11 FDEs, 1617 B compared, 1397 raw-equal, 220 relocation bytes", run.stdout)

    def test_registered_windows_use_this_packet(self):
        rows = {r["start"]: r for r in load_registry(ROOT)["windows"]}
        own = str((PACKET / "records.json").relative_to(ROOT))
        for i, record in enumerate(json.loads((PACKET / "records.json").read_text())["records"]):
            row = rows[record["start"]]
            self.assertEqual(row["id"], "node115-i3921-jsonrpsee-sync-shim-%x" % record["start"])
            self.assertEqual((row["end"], row["component"], row["dependency"]),
                             (record["end"], "foundation", "vendored-crates"))
            self.assertEqual(row["target_body_sha256"], record["target_sha256"])
            if row["evidence"] != own:
                self.assertIn(row["id"], (ROOT / row["evidence"]).read_text())
            else:
                self.assertEqual(row["relocations"]["pointer"], ["records", i, "relocations"])


if __name__ == "__main__":
    unittest.main()
