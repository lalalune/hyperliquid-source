import importlib.util, json, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-identity-readiness"
spec = importlib.util.spec_from_file_location("identity_readiness", PACKET / "readiness.py")
readiness = importlib.util.module_from_spec(spec)
spec.loader.exec_module(readiness)


class IdentityReadiness115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.saved = json.loads((PACKET / "readiness.json").read_text())
        cls.progress = {"components": {r["component"]: {"gates": r["gates"],
                        "total_function_windows": r["total_function_windows"]}
                        for r in cls.saved["components"]}}

    def rebuild(self):
        return json.loads(json.dumps(readiness.build(self.progress, self.saved["progress_json_sha256"])))

    def test_recorded_output_reproduces_from_ledger(self):
        self.assertEqual(self.rebuild(), self.saved)

    def test_totals_reconcile_with_ledger_summary(self):
        summary = json.loads((readiness.LEDGER / "summary.json").read_text())
        t = self.saved["totals"]
        self.assertEqual(t["first_party_exact_fde_windows"], summary["exact_window_first_party_extents"])
        inferred = summary["uncompared"]["same_attribution_neighbours_inference"]
        self.assertEqual(t["first_party_bracketed_residual_extents"],
                         sum(v for k, v in inferred.items() if k.startswith("first-party:")))

    def test_a_set_denominator_alone_does_not_make_a_gate_decidable(self):
        name = next(r["component"] for r in self.saved["components"]
                    if r["bracketed_residual_extents_inference"])
        self.progress["components"][name]["total_function_windows"] = 1
        try:
            row = next(r for r in self.rebuild()["components"] if r["component"] == name)
        finally:
            self.progress["components"][name]["total_function_windows"] = None
        self.assertFalse(row["identity_decidable"])
        self.assertNotIn("total_function_windows is null", row["blocking"])


if __name__ == "__main__":
    unittest.main()
