"""RE-004: rule (h) retirement of 39 assets twin windows (research/work-items/RE-004-node115-rule-h-retire)."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-004-node115-rule-h-retire"
sys.path.insert(0, str(ROOT / "tools"))


class AssetsRuleHRetire115(unittest.TestCase):
    def test_manifest(self):
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PKT / "MANIFEST.sha256").read_text().splitlines() if line.strip()), ['README.md', 'check.py', 'offline.log', 'pairs.json', 'retire.py', 'retired.json', 'verdicts.json'])
        for line in (PKT / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PKT / name.strip()).read_bytes()).hexdigest(), digest, name)

    def test_retired_windows_left_the_registry(self):
        from byte_progress import load_registry
        ids = {w["id"] for w in load_registry(ROOT)["windows"]}
        retired = json.loads((PKT / "retired.json").read_text())["retired"]
        self.assertEqual(len(retired), 39)
        self.assertEqual(sum(r["bytes"] for r in retired), 29373)
        for r in retired:
            self.assertNotIn(r["id"], ids)
            self.assertIn(r["reference"], ids)
        verdicts = json.loads((PKT / "verdicts.json").read_text())["windows"]
        kept = [v["id"] for v in verdicts if not v["different"]]
        self.assertEqual(len(kept), 0)
        for i in kept:
            self.assertIn(i, ids)

    def test_check_reproduces_verdicts(self):
        tmp = ROOT / "work"
        tmp.mkdir(exist_ok=True)
        out_json = tmp / "re004-rule-h-verdicts.json"
        out = subprocess.run([sys.executable, str(PKT / "check.py"), "--json", str(out_json)],
                             capture_output=True, text=True, check=True).stdout
        self.assertIn("depth 2 windows 39 bytes 29373 different 39 bytes_different 29373", out)
        got = json.loads(out_json.read_text())
        out_json.unlink()
        self.assertEqual(got, json.loads((PKT / "verdicts.json").read_text()))


if __name__ == "__main__":
    unittest.main()
