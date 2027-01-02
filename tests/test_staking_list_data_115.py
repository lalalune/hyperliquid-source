"""RE-001-i3928-staking-list-data: data objects read by the functions of the staking list, by the tests of the rerun packet."""
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("staking_list_data_checks", HERE / "test_node115_data_objects_rerun.py")
checks = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(checks)
checks.PACKET = HERE.parent / "research/work-items/RE-001-i3928-staking-list-data"
checks.TAIL = "-staking-list-data.json"


class StakingListData(checks.DataObjectsRerun):
    def test_every_object_is_read_by_a_listed_function(self):
        doc = json.loads((checks.PACKET / "records.json").read_text(encoding='utf-8'))
        self.assertTrue(doc["records"])
        self.assertEqual(len({r["address"] for r in doc["records"]}), len(doc["records"]))
        self.assertFalse(any(r["relocations"] for r in doc["records"]))

    def test_changed_inputs_are_refused(self):
        self.assertEqual(self.verify.controls(self.doc, self.blob, self.node, self.rel), 6)


if __name__ == "__main__":
    import unittest

    unittest.main()
