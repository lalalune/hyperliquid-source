"""Owner corrections for windows registered under action-dispatch in node #115 (#3924)."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-010-node115-action-dispatch-owner-corrections"
spec = importlib.util.spec_from_file_location("action_dispatch_owner_corrections_115", PACKET / "corrections.py")
corrections = importlib.util.module_from_spec(spec)
spec.loader.exec_module(corrections)


class ActionDispatchOwnerCorrections(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.records = json.loads((PACKET / "records.json").read_text(encoding='utf-8'))
        cls.found = corrections.derive()

    def test_records_match_the_target(self):
        corrections.check(self.found, self.records)

    def test_changed_names_are_rejected(self):
        records = copy.deepcopy(self.records)
        records["cases"][0]["variants"][1] = "setOracleX"
        with self.assertRaisesRegex(ValueError, "variants differs"):
            corrections.check(self.found, records)

    def test_changed_references_are_rejected(self):
        records = copy.deepcopy(self.records)
        records["cases"][0]["table_referenced_by"].pop()
        with self.assertRaisesRegex(ValueError, "table_referenced_by differs"):
            corrections.check(self.found, records)

    def test_old_owner_is_rejected(self):
        found = copy.deepcopy(self.found)
        found["cases"][2]["registered"] = "action-dispatch"
        with self.assertRaisesRegex(ValueError, "registered for action-dispatch"):
            corrections.check(found, self.records)

    def test_setter_records_match_the_target(self):
        corrections.check_setters(self.found, self.records)

    def test_setter_with_changed_caller_is_rejected(self):
        records = copy.deepcopy(self.records)
        records["setters"][0]["callers"][0]["start"] = "0x1"
        with self.assertRaisesRegex(ValueError, "callers differ"):
            corrections.check_setters(self.found, records)

    def test_setter_neighbour_owner_change_is_rejected(self):
        records = copy.deepcopy(self.records)
        records["setters"][0]["neighbours"][0]["registered"] = "dex-registry"
        with self.assertRaisesRegex(ValueError, "neighbours differ"):
            corrections.check_setters(self.found, records)

    def test_setter_old_owner_is_rejected(self):
        found = copy.deepcopy(self.found)
        found["setters"][3]["registered"] = "action-dispatch"
        with self.assertRaisesRegex(ValueError, "registered for action-dispatch"):
            corrections.check_setters(found, self.records)

    def test_std_generic_records_match_the_target(self):
        corrections.check_std(self.found, self.records)

    def test_std_generic_first_party_tag_is_rejected(self):
        found = copy.deepcopy(self.found)
        found["std_generics"][0]["registered"] = ["action-dispatch", None]
        with self.assertRaisesRegex(ValueError, "registered as"):
            corrections.check_std(found, self.records)

    def test_std_generic_changed_callee_is_rejected(self):
        records = copy.deepcopy(self.records)
        records["std_generics"][0]["callees"].pop()
        with self.assertRaisesRegex(ValueError, "callees differ"):
            corrections.check_std(self.found, records)


    def test_drop_copy_records_match_the_target(self):
        corrections.check_drops(self.found, self.records)

    def test_drop_copy_old_owner_is_rejected(self):
        found = copy.deepcopy(self.found)
        found["drop_copies"][0]["registered"] = "action-dispatch"
        with self.assertRaisesRegex(ValueError, "registered for action-dispatch"):
            corrections.check_drops(found, self.records)

    def test_drop_copy_foreign_callee_is_rejected(self):
        found = copy.deepcopy(self.found)
        found["drop_copies"][0]["callees"][-1]["registered"] = "exchange"
        with self.assertRaisesRegex(ValueError, "first-party callees registered"):
            corrections.check_drops(found, self.records)

if __name__ == "__main__":
    unittest.main()
