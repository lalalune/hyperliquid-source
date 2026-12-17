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
        hold = set(r["id"] for r in json.loads((PKT / "windows-component-promoted-hold.json").read_text())["records"])
        self.assertEqual(len(hold), 62)
        retired = [r for r in d["retired"] if r["id"] not in hold]
        self.assertEqual((len(retired), sum(r["bytes"] for r in retired)), (256, 45402))
        for r in d["retired"]:
            self.assertTrue(r["differing_sites"], r["id"])
        strict = set(r["id"] for r in json.loads((PKT / "windows-component.json").read_text())["records"])
        for r in retired:
            # a retired id may return only as a strict record (every site equal to its new canonical)
            if r["id"] not in strict:
                self.assertNotIn(r["id"], self.ids)
        self.assertTrue(hold <= set(r["id"] for r in d["retired"]))

    def test_hold_is_only_promoted_twins(self):
        shard = dict((w["id"], w) for w in json.loads((ROOT / "research/byte-windows/fde-twins-component.json").read_text())["windows"])
        for r in json.loads((PKT / "windows-component-promoted-hold.json").read_text())["records"]:
            w = shard[r["id"]]
            self.assertIn("prior_candidate", w)
            self.assertTrue(w["source"]["path"].startswith("research/work-items/RE-002-node115-"), w["id"])
            self.assertTrue(w["source"]["path"].endswith("-link/linked-code.bin"), w["id"])

    def test_shard_matches_records(self):
        recs = json.loads((PKT / "windows-component.json").read_text())["records"]
        hold = json.loads((PKT / "windows-component-promoted-hold.json").read_text())["records"]
        shard = json.loads((ROOT / "research/byte-windows/fde-twins-component.json").read_text())["windows"]
        self.assertEqual(sorted(r["id"] for r in recs + hold), sorted(w["id"] for w in shard))
        for w in shard:
            if "prior_candidate" not in w:
                self.assertIn("every relocation destination equals the canonical one", w["label"])

if __name__ == "__main__":
    unittest.main()
