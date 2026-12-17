import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
WORK = ROOT / "research/work-items/RE-002-i3929-rr03-public-deps-and-syslibs-audit"


class RR03PublicDepsAndSyslibsAuditTest(unittest.TestCase):
    def test_audit_and_negative_controls(self):
        mod = runpy.run_path(str(WORK / "audit.py"))
        doc = json.loads((WORK / "audit.json").read_text())
        s = mod["verify"](doc)
        self.assertEqual(s["z_vendor_total"], 131)
        self.assertEqual(s["dt_needed_target_total"], 7)
        self.assertEqual(s["verneed_target_total"], 53)
        self.assertEqual(s["verneed_satisfied_on_ubuntu2404"], 53)
        self.assertEqual(s["hl_node_lock_external_sources"], 0)
        self.assertEqual(mod["self_test"](doc), 6)

    def test_manifest_and_honest_open_status(self):
        doc = json.loads((WORK / "audit.json").read_text())
        self.assertEqual(doc["rr03_status"], "open")
        manifest = (WORK / "MANIFEST.sha256").read_text()
        for fname in ("README.md", "audit.json", "audit.py", "offline.log"):
            self.assertIn(fname, manifest)


if __name__ == "__main__":
    unittest.main()
