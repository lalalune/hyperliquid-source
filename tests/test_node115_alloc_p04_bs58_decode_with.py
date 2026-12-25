"""Check the alloc-p04 bs58 Vec<u8> decode_with rebuild (0x3d9e6a0) and its registry row."""
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT/"research/work-items/RE-002-node115-alloc-p04-bs58-decode-with"
sys.path.insert(0, str(ROOT/"tools"))
from byte_progress import load_registry  # noqa: E402
spec = importlib.util.spec_from_file_location("alloc_p04_bs58_decode_with", PACKET/"rebuild.py")
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)
rows = packet.rows


class AllocP04Bs58DecodeWith(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads((PACKET/"records.json").read_bytes())
        cls.code = (PACKET/"bodies.bin").read_bytes()
        cls.target = rows.insert.Target()

    def test_replay_reproduces_the_packet(self):
        report, code = rows.run()
        self.assertEqual(report, self.report)
        self.assertEqual(code, self.code)
        self.assertEqual(report["totals"], dict(functions=1, windows=1, bytes=376, relocation_fields=9))

    def test_one_changed_byte_is_rejected(self):
        row = self.report["functions"][0]
        code = self.code[row["source_offset"]:row["source_offset"]+row["length"]]
        table = bytes.fromhex(row["exception_table"])
        masked = {i for r in row["relocations"] for i in range(r["offset"], r["offset"]+4)}
        rows.compare(self.target, 0x3d9e6a0, code, row["relocations"], table)
        for at in (0, max(i for i in range(len(code)) if i not in masked)):
            changed = code[:at]+bytes([code[at] ^ 1])+code[at+1:]
            with self.assertRaisesRegex(ValueError, "outside its relocation fields"):
                rows.compare(self.target, 0x3d9e6a0, changed, row["relocations"], table)

    def test_wrong_panic_line_is_rejected(self):
        row = json.loads(json.dumps(self.report["functions"][0]))
        code = self.code[row["source_offset"]:row["source_offset"]+row["length"]]
        located = next(r for r in row["relocations"] if "constant" in r)
        located["constant"]["line"] += 1
        with self.assertRaises(ValueError):
            rows.compare(self.target, 0x3d9e6a0, code, row["relocations"], bytes.fromhex(row["exception_table"]))

    def test_operands(self):
        record = self.report["records"][0]
        self.assertEqual((record["start"], record["end"]), (0x3d9e6a0, 0x3d9e818))
        ops = {o["offset"]: o for o in record["operands"]}
        self.assertEqual(ops[173], dict(offset=173, slot="0x64e1aa8", destination="0x161b4d0"))
        self.assertEqual(ops[309], dict(offset=309, destination="0x43bd910"))
        self.assertEqual(sorted(o["location"] for o in record["operands"] if "location" in o),
                         ["bs58/src/decode.rs:106:21", "bs58/src/decode.rs:107:30", "bs58/src/decode.rs:108:23"])

    def test_registry_row_uses_the_packet(self):
        found = [w for w in load_registry(ROOT)["windows"] if w["target"] == "node115" and w["start"] == 0x3d9e6a0]
        self.assertEqual(len(found), 1)
        self.assertEqual((found[0]["end"], found[0]["dependency"], found[0]["component"]),
                         (0x3d9e818, "vendored-crates", "action-dispatch"))
        self.assertIn(PACKET.name, found[0]["evidence"])


if __name__ == "__main__":
    unittest.main()
