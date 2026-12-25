"""RE-001-i3914-l1-shared-list-data: data objects by the tests of the rerun packet, and the compiled unwind records of the l1-shared list."""
import csv
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


checks = load("l1_shared_list_data_checks", HERE / "test_node115_data_objects_rerun.py")
checks.PACKET = HERE.parent / "research/work-items/RE-001-i3914-l1-shared-list-data"
checks.TAIL = "-l1-shared-list-data.json"
REGISTER = checks.PACKET / "unwind/register.py"


class L1SharedListData(checks.DataObjectsRerun):
    def test_compiled_unwind_records_equal_the_node(self):
        load("l1_shared_list_unwind", REGISTER).check()
        with (checks.PACKET / "unwind/results.tsv").open() as f:
            rows = list(csv.DictReader(f, delimiter="\t"))
        self.assertEqual([r["start"] for r in rows if r["result"] != "equal"], ["0x40b9cd0"])
        self.assertEqual(len(rows), 23)

    def test_changed_unwind_records_are_refused(self):
        self.assertEqual(load("l1_shared_list_unwind", REGISTER).self_test(), 38)

    def test_the_two_frame_records_are_registered_once(self):
        index = json.loads((HERE.parent / "research/data-windows.json").read_text())
        spans = [(w["address"], w["address"] + w["size"]) for path in index["shards"]
                 for w in json.loads((HERE.parent / path).read_text()).get("data_windows") or [] if w["target"] == "node115" and w["section"] == ".eh_frame"]
        for row in (checks.PACKET / "unwind/records.tsv").read_text().splitlines()[1:]:
            at, size = int(row.split("\t")[1], 16), int(row.split("\t")[2])
            self.assertEqual(sum(a <= at and at + size <= b for a, b in spans), 1, hex(at))
