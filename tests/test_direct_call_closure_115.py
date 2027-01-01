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
        self.assertEqual(json.loads(json.dumps(self.summary, sort_keys=True)), json.loads((PACKET / "summary.json").read_text()))
        self.assertEqual(json.loads(json.dumps(self.rows, sort_keys=True)), json.loads((PACKET / "targets.json").read_text()))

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

    def test_location_path_classes_reproduce(self):
        spec2 = importlib.util.spec_from_file_location("closure_paths", PACKET / "paths.py")
        paths = importlib.util.module_from_spec(spec2)
        spec2.loader.exec_module(paths)
        summary, rows = paths.build()
        saved = json.loads((PACKET / "paths.json").read_text())
        self.assertEqual(json.loads(json.dumps({"by_sole_component": summary, "targets": rows}, sort_keys=True)), saved)
        self.assertEqual(paths.path_class("/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json/src/de.rs"), "vendored")
        self.assertEqual(paths.path_class("l1/src/exchange/impl_user.rs"), "first-party")
        self.assertEqual(paths.path_class("z_forks/bincode-fork/src/enc/write.rs"), "fork")
        self.assertEqual(paths.label(["std", "vendored"]), "vendored-path")


class ExclusiveClosureLevels115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec3 = importlib.util.spec_from_file_location("re001_direct_call_closure_levels", PACKET / "levels.py")
        cls.levels = importlib.util.module_from_spec(spec3)
        spec3.loader.exec_module(cls.levels)
        cls.summary, cls.rows = cls.levels.build()

    def test_recorded_outputs_reproduce(self):
        self.assertEqual(json.loads(json.dumps(self.summary, sort_keys=True)), json.loads((PACKET / "levels-summary.json").read_text()))
        self.assertEqual(json.loads(json.dumps(self.rows, sort_keys=True)), json.loads((PACKET / "levels.json").read_text()))

    def test_level_one_contains_every_sole_component_target(self):
        level1 = {(r["va"], r["component"]) for r in self.rows if r["level"] == 1}
        sole = {(r["va"], r["sole_component"]) for r in json.loads((PACKET / "targets.json").read_text())
                if r["sole_component"]}
        self.assertLessEqual(sole, level1)
        self.assertEqual(len(level1 - sole), 18)

    def test_extents_are_unique_and_totals_add_up(self):
        self.assertEqual(len({r["va"] for r in self.rows}), len(self.rows))
        per = self.summary["components"]
        self.assertEqual(self.summary["exclusive_extents"], sum(c["exclusive_extents"] for c in per.values()))
        self.assertEqual(self.summary["exclusive_bytes"], sum(r["size"] for r in self.rows))
        for comp, c in per.items():
            self.assertEqual(c["exclusive_bytes"], sum(x["bytes"] for x in c["by_location_label"].values()), comp)

    def test_objdump_cross_checked_deep_members(self):
        rows = {r["va"]: r for r in self.rows}
        for callee, caller in (("0x420a0d0", "0x448ae20"), ("0x5aef7f0", "0x5aef3a0")):
            self.assertEqual(rows[callee]["component"], "exchange")
            self.assertEqual(rows[caller]["component"], "exchange")
            self.assertEqual(rows[callee]["level"], rows[caller]["level"] + 1)


if __name__ == "__main__":
    unittest.main()
