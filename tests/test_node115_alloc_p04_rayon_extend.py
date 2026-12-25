"""Check the alloc-p04 rayon par_extend rebuild (ten codegen units) and the registry rows that use it."""
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT/"research/work-items/RE-002-node115-alloc-p04-rayon-extend"
sys.path.insert(0, str(ROOT/"tools"))
from byte_progress import load_registry  # noqa: E402
spec = importlib.util.spec_from_file_location("alloc_p04_rayon_extend", PACKET/"rebuild.py")
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)
rows = packet.ops.rows


class AllocP04RayonExtend(unittest.TestCase):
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
        self.assertEqual(report["totals"], dict(functions=3, windows=3, bytes=36, relocation_fields=3))

    def test_one_changed_byte_is_rejected(self):
        for record in self.report["records"]:
            code, relocations, table = self.source(record)
            masked = {i for r in relocations for i in range(r["offset"], r["offset"]+4)}
            at = max(i for i in range(len(code)) if i not in masked)
            changed = code[:at]+bytes([code[at] ^ 1])+code[at+1:]
            rows.compare(self.target, record["start"], code, relocations, table)
            with self.assertRaisesRegex(ValueError, "outside its relocation fields"):
                rows.compare(self.target, record["start"], changed, relocations, table)

    def test_each_par_extend_jumps_to_its_own_collect(self):
        """The collect_with_consumer windows belong to RE-002-i3912-rayon-collect; each jump must reach its own type."""
        functions = self.report["functions"]
        pairs = {}
        for r in self.report["records"]:
            f = functions[r["function"]]
            if f["kind"] == "par_extend":
                self.assertEqual(len(f["relocations"]), 1)
                goal = f["relocations"][0]["symbol"]
                self.assertIn("21collect_with_consumer", goal)
                element = next(t for t in ("4H112", "4E112", "3E40") if t in goal.split("14special_extend")[0])
                pairs[r["start"]] = (int(r["operands"][0]["destination"], 16), element)
        self.assertEqual(pairs, {0x3d9c4b0: (0x4301b30, "3E40"), 0x3d9ce60: (0x4301e90, "4H112"),
                                 0x3d9d160: (0x4301ce0, "4E112")})
        registry = {w["start"]: w for w in load_registry(ROOT)["windows"] if w["target"] == "node115"}
        for start, _ in pairs.values():
            self.assertIn("RE-002-i3912-rayon-collect", registry[start]["evidence"])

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

    def test_profile_uses_ten_codegen_units(self):
        self.assertIn("codegen-units = 10", (PACKET/"Cargo.toml").read_text())

    def test_thunks_are_registered_by_the_par_extend_packet_not_here(self):
        registry = {w["start"]: w for w in load_registry(ROOT)["windows"] if w["target"] == "node115"}
        for record in self.report["records"]:
            row = registry[record["start"]]
            self.assertEqual(row["end"], record["end"])
            self.assertNotIn(PACKET.name, row["evidence"])


if __name__ == "__main__":
    unittest.main()
