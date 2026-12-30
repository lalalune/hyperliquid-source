import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import mid_market_order_builder_115 as tool  # noqa: E402

PACKET = ROOT / "research" / "work-items" / "RE-014-mid-market-order-builder-115"


def load(cls):
    cls.image = tool.load_image()
    cls.harness = tool.Harness(cls.image)


class MidMarketOrderBuilderTest(unittest.TestCase):
    setUpClass = classmethod(load)

    def limit_of(self, result):
        self.assertIn("insert", result)
        return struct.unpack_from("<Q", result["insert"][2], 0x90)[0]

    def test_digest_mismatch_is_rejected(self):
        with self.assertRaisesRegex(tool.EvidenceError, "SHA-256 mismatch"):
            tool.load_image(expected="0" * 64)

    def test_nobits_and_unmapped_addresses_are_rejected(self):
        bss = self.image.named[".bss"]
        self.assertEqual(bss["type"], 8)
        with self.assertRaisesRegex(tool.EvidenceError, "outside file-backed"):
            self.image.offset(bss["address"] + bss["size"] - 8)
        with self.assertRaisesRegex(tool.EvidenceError, "not an FDE start"):
            self.image.exact_fde(tool.BUILDERS[0] + 1)

    def test_sell_adds_a_whole_tick_on_an_exact_multiple(self):
        buy = tool.BuilderCase("buy", 2500000, 2500000, side=0)
        sell = tool.BuilderCase("sell", 2500000, 2500000, side=1)
        self.assertEqual(self.limit_of(self.harness.run_builder(0, buy)), 2575000)
        self.assertEqual(self.limit_of(self.harness.run_builder(0, sell)), 2425100)
        self.assertEqual(self.limit_of(self.harness.run_builder(2, sell)), 2000100)

    def test_every_copy_matches_on_named_cases(self):
        cases = tool.builder_cases()[:60]
        for copy in range(len(tool.BUILDER_ROWS)):
            for case in cases:
                self.assertIsNone(tool.compare_builder(self.harness, copy, case))

    def test_empty_side_gives_the_no_price_word(self):
        result = self.harness.run_builder(1, tool.BuilderCase("empty", 0, 7))
        self.assertEqual(result["out"], (tool.TAG_NONE, tool.NO_PRICE))
        self.assertEqual(result["drops"], [tool.ERROR_WORD])

    def test_panics_carry_their_locations(self):
        result = self.harness.run_builder(0, tool.BuilderCase("dex", 5, 5, asset=10000, markets=1))
        self.assertEqual(result["stop"], ("unwrap", tool.LOCATION_BUILDER, tool.ERROR_WORD, tool.UNWRAP_MESSAGE))
        result = self.harness.run_builder(4, tool.BuilderCase("decimals", 5, 5, decimals=7))
        self.assertEqual(result["stop"], ("index", tool.LOCATION_TICK_DECIMALS))
        relative = {slot: addend for slot, kind, addend, _ in self.image.relocations() if kind == 8}
        path, line, column = self.image.location(tool.LOCATION_BUILDER, relative)
        self.assertTrue(path.endswith("clearinghouses.rs"))
        self.assertEqual((line, column), (11, 29))

    def test_tick_ladder_and_cap(self):
        for helper in tool.TICKS:
            self.assertEqual(self.harness.run_tick(3, 99999, 0, 8, 0, helper), {"tick": 1})
            self.assertEqual(self.harness.run_tick(3, 100000, 0, 8, 0, helper), {"tick": 10})
            self.assertEqual(self.harness.run_tick(3, 10 ** 19, 0, 8, 0, helper), {"tick": 10 ** 6})
            self.assertEqual(self.harness.run_tick(3, 10 ** 12, 4, 8, 0, helper), {"tick": 100})
            self.assertEqual(self.harness.run_tick(10000, 5, 2, 8, 1, helper), {"tick": 1})
            self.assertEqual(self.harness.run_tick(3, 5, 7, 8, 0, helper)["stop"], ("index", tool.LOCATION_TICK_DECIMALS))
            self.assertEqual(self.harness.run_tick(8, 5, 2, 8, 0, helper)["stop"], ("panic", tool.LOCATION_TICK_MARKET))

    def test_round_is_half_away_from_zero(self):
        for value, expected in ((2.5, 3.0), (-2.5, -3.0), (0.49999999999999994, 0.0), (1234.5, 1235.0)):
            self.assertEqual(self.harness.run_round(value), tool.to_bits(expected))

    def test_wrong_reconstructions_are_caught(self):
        cases = tool.builder_cases()
        for name, _ in tool.NEGATIVES:
            caught = any(tool.compare_builder(self.harness, copy, case, name)
                         for copy in (0, 2) for case in cases)
            self.assertTrue(caught, name)

    def test_flipped_side_branch_is_detected(self):
        rows = tool.decode_range(self.image, *self.image.exact_fde(tool.BUILDERS[0]))
        side = next(row for row in rows if row.op == "jcc" and row.size == 2 and row.va > tool.BUILDERS[0] + 0x100)
        harness = tool.Harness(self.image, tool.mutate_patch(self.image, side.va, 0))
        failures = [tool.compare_builder(harness, 0, case) for case in tool.builder_cases()[:4]]
        self.assertTrue(any(failures))

    def test_factor_bytes_are_pinned(self):
        blob = bytearray(self.image.blob)
        at = self.image.offset(tool.FACTOR_AT[0.97])
        blob[at] ^= 1
        with self.assertRaisesRegex(tool.EvidenceError, "price factors"):
            tool.builder_pins(tool.Image(bytes(blob)))
        pins = tool.builder_pins(self.image)
        self.assertEqual([pin["record_48"] for pin in pins], [6, 6, 1, 1, 6, 1])
        self.assertEqual([pin["field_set"] for pin in pins], [0, 1, 0, 1, 0, 0])

    def test_static_files_regenerate(self):
        files = tool.render(tool.analyse(self.image, full=False))
        for name, text in files.items():
            if name in ("mutations.tsv", "evidence.json"):
                continue
            self.assertEqual((PACKET / name).read_text(encoding="ascii"), text, name)

    def test_manifest_matches(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-014-mid-market-order-builder-115/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'builder_cases.tsv', 'callers.tsv', 'copy_differences.tsv', 'evidence.json', 'factor_loads.tsv', 'functions.tsv', 'mutations.tsv', 'negative_controls.tsv', 'order_record.tsv', 'tick_cases.tsv'])
        import hashlib
        rows = (PACKET / "MANIFEST.sha256").read_text().splitlines()
        self.assertTrue(rows)
        for row in rows:
            digest, name = row.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)



class ExactTypeControls(unittest.TestCase):
    def test_exact_operands(self):
        class Va(int):
            pass
        class Keys(list):
            pass
        class Text(str):
            pass
        class Got(tuple):
            pass
        class Map(dict):
            pass
        class Blob(bytes):
            pass
        class Real(float):
            pass
        class Buf(bytearray):
            pass
        self.assertEqual(tool.to_float(tool.to_bits(1.5)), 1.5)
        self.assertEqual(next(tool.lcg(0x1155)), next(tool.lcg(0x1155)))
        self.assertEqual(tool.spec_round(2.5), 3.0)
        self.assertEqual(tool.spec_round(-2.5), -3.0)
        self.assertEqual(tool.spec_tick(123456, 2), 10)
        self.assertEqual(tool.spec_tick(123, 2), 1)
        self.assertEqual(tool.spec_millis((1970 << 13 | 1 << 4, 0, 1000000)), 1)
        self.assertEqual(tool.spec_price(100, 1.03), 103)
        self.assertEqual(tool.spec_limit(100, 0, 2, (1.03, 0.97)), 103)
        self.assertEqual(tool.spec_limit(100, 1, 2, (1.03, 0.97)), 98)
        self.assertEqual(tool.spec_mid(100, 102), 101)
        self.assertEqual(tool.spec_tick_run(5, 123456, 2, 8, 0), {'tick': 10})
        self.assertEqual(tool.outcome_name({'insert': 1}), 'insert')
        self.assertEqual(tool.date_text((1970, 1, 2)), '0x7b2/1/2')
        for fn, args in ((tool.to_float, (Va(0),)),
                         (tool.to_float, (True,)),
                         (tool.to_bits, (Real(1.5),)),
                         (tool.to_bits, (1,)),
                         (tool.spec_round, (Real(2.5),)),
                         (tool.spec_round, (2,)),
                         (tool.spec_tick, (Va(123456), 2)),
                         (tool.spec_tick, (123456, Va(2))),
                         (tool.spec_tick, (123456, 2, Text('tick cap seven'))),
                         (tool.spec_millis, (Got((1970 << 13 | 1 << 4, 0, 1000000)),)),
                         (tool.spec_millis, ((1970 << 13 | 1 << 4, 0, 1000000), Text('time not clamped'))),
                         (tool.spec_price, (Va(100), 1.03)),
                         (tool.spec_price, (100, Real(1.03))),
                         (tool.spec_price, (100, 1)),
                         (tool.spec_limit, (Va(100), 0, 2, (1.03, 0.97))),
                         (tool.spec_limit, (100, True, 2, (1.03, 0.97))),
                         (tool.spec_limit, (100, 0, Va(2), (1.03, 0.97))),
                         (tool.spec_limit, (100, 0, 2, Keys([1.03, 0.97]))),
                         (tool.spec_mid, (Va(100), 102)),
                         (tool.spec_mid, (100, Va(102))),
                         (tool.spec_tick_run, (Va(5), 123456, 2, 8, 0)),
                         (tool.spec_tick_run, (5, Va(123456), 2, 8, 0)),
                         (tool.spec_tick_run, (5, 123456, 2, Va(8), 0)),
                         (tool.outcome_name, (Map({'insert': 1}),)),
                         (tool.date_text, (Got((1970, 1, 2)),))):
            with self.assertRaisesRegex(ValueError, 'exact'):
                fn(*args)
        with self.assertRaisesRegex(ValueError, 'exact'):
            next(tool.lcg(Va(0x1155)))


class DeletedFieldControls(unittest.TestCase):
    def test_deleted_fields_refuse_before_mutating(self):
        # del memory.heap crashed reset() with AttributeError only
        # after the stack was already refilled.
        memory = tool.Memory(None)
        memory.stack[0] = 0
        del memory.heap
        with self.assertRaises(ValueError):
            memory.reset()
        self.assertEqual(memory.stack[0], 0)
        with self.assertRaises(ValueError):
            memory.write(tool.HEAP_BASE, 8, 1)
        memory = tool.Memory(None)
        memory.write(tool.HEAP_BASE, 8, 0x1122334455667788)
        self.assertEqual(memory.read(tool.HEAP_BASE, 8),
                         0x1122334455667788)



class Surrogate1045Test(unittest.TestCase):
    def test_refuses_malformed_input_1045(self):
        # Malformed input passed unchecked, so the outcome carried
        # text that cannot be written as UTF-8 (or died raw)
        # instead of refusing the input itself.
        with self.assertRaisesRegex(tool.EvidenceError, "load_image"):
            tool.load_image(tool.pathlib.Path('\ud800'))
        with self.assertRaisesRegex(tool.EvidenceError, "load_image"):
            tool.load_image(tool.BINARY, expected='\ud800')
        with self.assertRaisesRegex(tool.EvidenceError, "write_outputs"):
            tool.write_outputs(tool.pathlib.Path('\ud800'), {})
        with self.assertRaisesRegex(tool.EvidenceError, "write_outputs"):
            tool.write_outputs('', {})
        with self.assertRaisesRegex(tool.EvidenceError, "write_outputs"):
            tool.write_outputs('out', {'\ud800': 'x'})
        with self.assertRaisesRegex(tool.EvidenceError, "write_outputs"):
            tool.write_outputs('out', {'a.txt': '\ud800'})
        with self.assertRaisesRegex(tool.EvidenceError, "main"):
            tool.main(['\ud800'])
        with self.assertRaisesRegex(tool.EvidenceError, "main"):
            tool.main(['--out', '\ud800'])
        with self.assertRaisesRegex(tool.EvidenceError, "main"):
            tool.main('--out')
        with self.assertRaises(SystemExit) as _help:
            tool.main(['--help'])
        self.assertEqual(_help.exception.code, 0)
        import tempfile
        with tempfile.TemporaryDirectory() as _dir:
            tool.write_outputs(_dir, {'a.txt': 'x\n'})
            self.assertEqual((tool.pathlib.Path(_dir) / 'a.txt').read_text(), 'x\n')
        with self.assertRaisesRegex(tool.EvidenceError, "mismatch"):
            tool.load_image(tool.BINARY, "0" * 64)
if __name__ == "__main__":
    unittest.main()
