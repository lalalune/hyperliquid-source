import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-015-node115-info-api-core-owners"


class InfoApiCoreOwners115Test(unittest.TestCase):
    def test_manifest(self) -> None:
        rows = [l.split(None, 1) for l in (PKT / "MANIFEST.sha256").read_text().splitlines() if l.strip()]
        self.assertGreaterEqual(len(rows), 4)
        for digest, rel in rows:
            self.assertEqual(hashlib.sha256((PKT / rel).read_bytes()).hexdigest(), digest, rel)

    def test_reproduces_observations(self) -> None:
        out = subprocess.run([sys.executable, "-B", str(PKT / "owners.py")], cwd=ROOT,
                             capture_output=True, text=True, check=True).stdout
        self.assertEqual(json.loads(out), json.loads((PKT / "observations.json").read_text()))
        by = {f["start"]: f for f in json.loads(out)["functions"]}
        for twin, caller in (("0x2aeaef0", "0x2ae41e0"), ("0x2cb6500", "0x2cde430")):
            self.assertEqual(by[twin]["crates"]["node"], 22)
            self.assertLess(by[twin]["crates"]["info_server"], by[twin]["crates"]["node"])
            self.assertEqual({c["fde"] for c in by[twin]["direct_callers"]}, {caller})
        self.assertEqual(by["0x2c7fd80"]["location_files"]["info_server/src/f_types/position.rs"], 1)
        for ctl in ("0x2e3ed10", "0x29738e0"):
            self.assertEqual(by[ctl]["role"], "control")
            self.assertEqual(max(by[ctl]["crates"], key=by[ctl]["crates"].get), "info_server")


if __name__ == "__main__":
    unittest.main()
