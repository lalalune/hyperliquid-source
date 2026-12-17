import importlib.util, json, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-direct-call-closure"
spec = importlib.util.spec_from_file_location("direct_call_closure", PACKET / "closure.py")
closure = importlib.util.module_from_spec(spec)
spec.loader.exec_module(closure)


class DirectCallClosure115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.summary, cls.rows = closure.build()

    def test_recorded_outputs_reproduce(self):
        self.assertEqual(json.loads(json.dumps(self.summary)), json.loads((PACKET / "summary.json").read_text()))
        self.assertEqual(json.loads(json.dumps(self.rows)), json.loads((PACKET / "targets.json").read_text()))

    def test_sole_component_rows_are_backed_by_verified_callers(self):
        for r in self.rows:
            if r["sole_component"]:
                self.assertGreater(r["verified_direct_callers"], 0, r["va"])
                self.assertEqual(set(r["caller_owners"]), {r["sole_component"]}, r["va"])
                self.assertIn(r["sole_component"], r["reached_from"], r["va"])

    def test_objdump_cross_checked_sample(self):
        row = next(r for r in self.rows if r["va"] == "0x21f7ff0")
        self.assertEqual((row["sole_component"], row["verified_direct_callers"]), ("exchange", 1))

    def test_totals(self):
        per = self.summary["components"].values()
        self.assertEqual(self.summary["uncompared_targets"], len(self.rows))
        self.assertEqual(self.summary["sole_component_targets"], sum(c["sole_component_targets"] for c in per))


if __name__ == "__main__":
    unittest.main()
