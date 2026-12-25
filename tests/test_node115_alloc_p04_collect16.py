"""Check the alloc-p04 collect16 rebuild (sixteen codegen units) and the registry rows that use it."""
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT/"research/work-items/RE-002-node115-alloc-p04-collect16"
sys.path.insert(0, str(ROOT/"tools"))
from byte_progress import load_registry  # noqa: E402
spec = importlib.util.spec_from_file_location("alloc_p04_collect16", PACKET/"rebuild.py")
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)
rows = packet.ops.rows


class AllocP04Collect16(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads((PACKET/"records.json").read_bytes())
        cls.code = (PACKET/"bodies.bin").read_bytes()
        cls.target = rows.insert.Target()

    def source(self, record):
        row = self.report["functions"][record["function"]]
        code = self.code[row["source_offset"]:row["source_offset"]+row["length"]]
        return code, row["relocations"], bytes.fromhex(row["exception_table"])

    def test_replay_reproduces_the_packet(self):
        report, code = rows.run()
        self.assertEqual(report, self.report)
        self.assertEqual(code, self.code)
        self.assertEqual(report["totals"], dict(functions=5, windows=5, bytes=1841, relocation_fields=32))

    def test_one_changed_byte_is_rejected(self):
        for record in self.report["records"]:
            code, relocations, table = self.source(record)
            masked = {i for r in relocations for i in range(r["offset"], r["offset"]+4)}
            at = max(i for i in range(len(code)) if i not in masked)
            changed = code[:at]+bytes([code[at] ^ 1])+code[at+1:]
            rows.compare(self.target, record["start"], code, relocations, table)
            with self.assertRaisesRegex(ValueError, "outside its relocation fields"):
                rows.compare(self.target, record["start"], changed, relocations, table)

    def test_no_symbol_stands_for_two_windows(self):
        functions = self.report["functions"]
        own = {}
        for r in self.report["records"]:
            own.setdefault(functions[r["function"]]["symbol"], set()).add(r["start"])
        self.assertTrue(all(len(v) == 1 for v in own.values()))
        for r in self.report["records"]:
            for rel, op in zip(functions[r["function"]]["relocations"], r["operands"], strict=True):
                if rel["symbol"] in own and "destination" in op:
                    self.assertEqual({int(op["destination"], 16)}, own[rel["symbol"]])

    def test_equal_functions_registered_elsewhere_are_not_claimed(self):
        registry = {w["start"]: w for w in load_registry(ROOT)["windows"] if w["target"] == "node115"}
        starts = {r["start"] for r in self.report["records"]}
        for start in (0x4592030, 0x3d715e0, 0x45339a0, 0x3d71420):
            self.assertNotIn(start, starts)
            self.assertNotIn(PACKET.name, registry[start]["evidence"])

    def test_profile_uses_sixteen_codegen_units(self):
        self.assertIn("codegen-units = 16", (PACKET/"Cargo.toml").read_text())

    def test_registry_rows_use_the_packet(self):
        registry = {w["start"]: w for w in load_registry(ROOT)["windows"] if w["target"] == "node115"}
        pkt_bin = str(PACKET.relative_to(ROOT)/"bodies.bin")
        for i, record in enumerate(self.report["records"]):
            live = registry[record["start"]]
            self.assertEqual(live["end"], record["end"])
            row = live
            while row["source"]["path"] != pkt_bin and "prior_candidate" in row:
                row = row["prior_candidate"]
            self.assertEqual(row["source"]["path"], pkt_bin)
            self.assertEqual((live["start"], live["end"], live["target_body_sha256"]),
                             (row["start"], row["end"], row["target_body_sha256"]))
            self.assertEqual(row["relocations"]["pointer"], ["records", i, "relocations"])
            self.assertEqual(row["source"]["offset"], record["source_offset"])


if __name__ == "__main__":
    unittest.main()
