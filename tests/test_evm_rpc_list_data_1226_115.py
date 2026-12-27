"""RE-002-i3922-evm-rpc-list-data-1226: data objects by the tests of the rerun packet, and the addresses that stay open."""
import importlib.util
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("evm_rpc_list_data_checks", HERE / "test_node115_data_objects_rerun.py")
checks = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checks)
checks.PACKET = HERE.parent / "research/work-items/RE-002-i3922-evm-rpc-list-data-1226"
checks.TAIL = "-evm-rpc-list-data-1226.json"


class EvmRpcListData(checks.DataObjectsRerun):
    def test_open_addresses_are_not_registered_here(self):
        left = [int(line.split("\t")[0], 16) for line in (checks.PACKET / "left.tsv").read_text().splitlines()[1:]]
        self.assertEqual(len(left), 66)
        for record in self.doc["records"]:
            self.assertFalse(any(record["address"] <= a < record["address"] + record["size"] for a in left))


del checks.DataObjectsRerun
