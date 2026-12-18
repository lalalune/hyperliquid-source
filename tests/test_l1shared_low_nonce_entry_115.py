"""RE-001 #3914. Both nonce entry panic operands must reference the full Location."""
import importlib.util
import json
from pathlib import Path
import unittest


PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-001-node115-l1shared-low-nonce-entry"
SPEC = importlib.util.spec_from_file_location("nonce_entry_115", PACKET / "verify.py")
probe = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(probe)


class EntryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.record = json.loads((PACKET / "records.json").read_bytes())
        cls.target = probe.Elf((probe.ROOT / "artifacts/node/115/hl-node").read_bytes())

    def test_complete_comparison(self):
        r = self.record
        self.assertEqual(probe.digest(self.target.data), r["target_sha256"])
        self.assertEqual(self.target.relative(0x64e7ee8), probe.START)
        self.assertEqual(self.target.relative(0x64df620), 0x1680cbf)
        for path, digest in r["source_hashes"].items():
            self.assertEqual(probe.digest((probe.BASE / path).read_bytes()), digest)
        source = (PACKET / "body.bin").read_bytes()
        target = self.target.read(probe.START, 313)
        self.assertEqual(source.hex(), r["compiled_hex"])
        self.assertEqual(target.hex(), r["target_hex"])
        result = probe.lookup.assess(source, target, r["compiled_start"], r["fields"])
        self.assertEqual(result, r["byte_comparison"])
        self.assertEqual(result["equal_non_relocation_bytes"], 285)
        self.assertEqual(probe.lookup.mutations(r), 633)

    def test_full_path(self):
        r = self.record
        pc = [f for f in r["fields"] if f["type"] == 2]
        self.assertEqual([f["offset"] for f in pc], [284, 300])
        self.assertEqual(len({f["compiled_va"] for f in pc}), 1)
        for f in pc:
            path = probe.lookup.location(self.target, f["target_va"])
            probe.check_location(r["location"]["path"].encode(), path)
            with self.assertRaisesRegex(ValueError, "full panic path"):
                probe.check_location(b"/elsewhere/indexmap/src/map/core/entry.rs", path)
            with self.assertRaisesRegex(ValueError, "full panic path"):
                probe.check_location(path, path[:-1] + b"x")

    def test_redirect_with_rewritten_record(self):
        r = self.record
        fields = r["fields"].copy()
        fields[1] = dict(fields[1], target_va=0x3ec72b0)
        data = bytearray.fromhex(r["target_hex"])
        data[111:115] = (0x3ec72b0 - probe.START - 115).to_bytes(4, "little", signed=True)
        with self.assertRaises(ValueError):
            probe.lookup.assess(bytes.fromhex(r["compiled_hex"]), data, r["compiled_start"], fields)

    def test_helper_contracts(self):
        for addr, h in self.record["helpers"].items():
            code = self.target.read(int(addr, 16), h["target_size"])
            self.assertEqual(probe.digest(code), h["target_sha256"])
        code = self.target.read(0x3ee6e80, 300)
        changed = bytearray(code)
        changed[100] ^= 1
        with self.assertRaisesRegex(ValueError, "table probe"):
            probe.check_helper(111, changed, code)

    def test_cross_checkout_symbol_comparison(self):
        r = self.record
        fields = r["fields"].copy()
        fields[0] = dict(fields[0], symbol=fields[0]["symbol"][:-17] + "a" * 16 + "E")
        probe.replay(r, dict(r, fields=fields))
        fields[0] = dict(fields[0], symbol=fields[0]["symbol"].replace("4hash", "4find"))
        with self.assertRaisesRegex(ValueError, "symbol drift"):
            probe.replay(r, dict(r, fields=fields))
        fields = r["fields"].copy()
        fields[3] = dict(fields[3], symbol="anon." + "a" * 32 + ".5")
        with self.assertRaisesRegex(ValueError, "inconsistent rename"):
            probe.replay(r, dict(r, fields=fields))
