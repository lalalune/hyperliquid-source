"""Rule (h) for the RE-001 FDE component twins: every recorded twin resolves every masked site to the canonical destination."""
import json, subprocess, sys, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-001-node115-foundation-fde-twins"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress


class FdeTwinsRuleH(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ids = set(w["id"] for w in byte_progress.load_registry(str(ROOT))["windows"])

    def test_component_records_all_same_destination(self):
        out = subprocess.run([sys.executable, "-B", str(PKT / "rule_h_twins.py"), "component"], cwd=ROOT,
                             capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr[-2000:])
        self.assertIn("every recorded component twin resolves every masked site", out.stdout)

    def test_retired_component_twins_not_registered(self):
        d = json.loads((PKT / "rule-h-component-before.json").read_text())
        self.assertEqual((d["summary"]["differ"], d["summary"]["differ_bytes"]), (318, 52177))
        held = json.loads((PKT / "windows-component-promoted-hold.json").read_text())
        hold = set(r["id"] for r in held["records"])
        self.assertEqual((held["status"], len(hold)), ("retired", 62))
        retired = [r for r in d["retired"] if r["id"] not in hold]
        self.assertEqual((len(retired), sum(r["bytes"] for r in retired)), (256, 45402))
        for r in d["retired"]:
            self.assertTrue(r["differing_sites"], r["id"])
        strict = set(r["id"] for r in json.loads((PKT / "windows-component.json").read_text())["records"])
        for r in d["retired"]:
            if r["id"] not in strict:
                self.assertNotIn(r["id"], self.ids)
        self.assertTrue(hold <= set(r["id"] for r in d["retired"]))

    def test_formerly_held_twins_retired(self):
        """PR 11254 withdrew the 1f24c4dd8b placed credit that had kept these 62 registered."""
        hold = set(r["id"] for r in json.loads((PKT / "windows-component-promoted-hold.json").read_text())["records"])
        self.assertFalse(hold & self.ids)

    def test_shard_matches_records(self):
        recs = json.loads((PKT / "windows-component.json").read_text())["records"]
        shard = json.loads((ROOT / "research/byte-windows/fde-twins-component.json").read_text())["windows"]
        self.assertEqual(sorted(r["id"] for r in recs), sorted(w["id"] for w in shard))
        for w in shard:
            self.assertIn("every relocation destination equals the canonical one", w.get("prior_candidate", w)["label"])

if __name__ == "__main__":
    unittest.main()
