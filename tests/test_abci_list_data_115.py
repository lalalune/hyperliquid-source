"""RE-009-node115-abci-list-data: data objects read by the functions of the abci list, by the tests of the rerun packet."""
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("abci_list_data_checks", HERE / "test_node115_data_objects_rerun.py")
checks = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(checks)
checks.PACKET = HERE.parent / "research/work-items/RE-009-node115-abci-list-data"
checks.TAIL = "-abci-list-data.json"


class AbciListData(checks.DataObjectsRerun):
    def test_objects_do_not_overlap_and_left_addresses_stay_open(self):
        records = json.loads((checks.PACKET / "records.json").read_text(encoding='utf-8'))["records"]
        spans = sorted((r["address"], r["address"] + r["size"]) for r in records)
        self.assertEqual(len(spans), 98)
        self.assertTrue(all(a[1] <= b[0] for a, b in zip(spans, spans[1:])))
        left = [int(line.split("\t")[0], 16) for line in (checks.PACKET / "left.tsv").read_text(encoding='utf-8').splitlines()[1:]]
        self.assertEqual(len(set(left)), 117)
        self.assertFalse(any(a <= x < b for x in left for a, b in spans))

    def test_changed_inputs_are_refused(self):
        self.assertEqual(self.verify.controls(self.doc, self.blob, self.node, self.rel), 6)


if __name__ == "__main__":
    import unittest

    unittest.main()
