"""Check alloy-chains NamedChain::from_chain_id (RE-002-node115-alloy-chains-named) and the registry row that uses it."""
import copy
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-alloy-chains-named"
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import load_registry  # noqa: E402
spec = importlib.util.spec_from_file_location("alloy_chains_named", PACKET / "rebuild.py")
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)
spec = importlib.util.spec_from_file_location("alloy_chains_named_control", PACKET / "control.py")
control = importlib.util.module_from_spec(spec)
spec.loader.exec_module(control)


class AlloyChainsNamed(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads((PACKET / "records.json").read_bytes())
        cls.code = (PACKET / "bodies.bin").read_bytes()
        cls.target = packet.insert.Target()

    def source(self, record):
        row = self.report["functions"][record["function"]]
        code = self.code[row["source_offset"]:row["source_offset"] + row["length"]]
        return code, row["relocations"], bytes.fromhex(row["exception_table"])

    def test_replay_reproduces_the_packet(self):
        report, code = packet.run()
        self.assertEqual(report, self.report)
        self.assertEqual(code, self.code)
        self.assertEqual(report["totals"], dict(functions=1, windows=1, bytes=2446, relocation_fields=1))
        self.assertEqual([(r["start"], r["end"]) for r in report["records"]], [(0x141eda0, 0x141f72e)])

    def test_one_changed_byte_or_switch_entry_is_rejected(self):
        for record in self.report["records"]:
            code, rows, table = self.source(record)
            masked = set(i for r in rows for i in range(r["offset"], r["offset"] + 4))
            at = max(i for i in range(len(code)) if i not in masked)
            changed = code[:at] + bytes([code[at] ^ 1]) + code[at + 1:]
            packet.compare(self.target, record["start"], code, rows, table)
            with self.assertRaisesRegex(ValueError, "outside its relocation fields"):
                packet.compare(self.target, record["start"], changed, rows, table)
            other = copy.deepcopy(rows)
            switch = next(r for r in other if "switch" in r.get("constant", ()))
            switch["constant"]["switch"][7] += 1
            with self.assertRaisesRegex(ValueError, "other switch table"):
                packet.compare(self.target, record["start"], code, other, table)

    def test_node_returns_known_ids_only(self):
        node = control.Node()
        self.assertEqual([i for i in range(1, 12) if control.lookup(node, i) == i], [1, 2, 3, 4, 5, 10])
        self.assertTrue(all(control.lookup(node, i) == 0 for i in (0, 6, 9, 11, 2 ** 64 - 1)))

    def test_registry_row_uses_the_packet(self):
        rows = dict((w["start"], w) for w in load_registry(ROOT)["windows"] if w["target"] == "node115")
        for i, record in enumerate(self.report["records"]):
            row = rows[record["start"]]
            self.assertEqual((row["end"], row["dependency"], row["component"]), (record["end"], "vendored-crates", "foundation"))
            self.assertEqual(row["source"]["path"], "research/work-items/RE-002-node115-alloy-chains-named/bodies.bin")
            self.assertEqual(row["relocations"]["pointer"], ["records", i, "relocations"])


if __name__ == "__main__":
    unittest.main()
