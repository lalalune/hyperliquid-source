"""Controls for the node #115 oracle update dispatch reconstruction (root 0x2753b90, body 0x2d35a80, drop glue)."""
import datetime
import json
from pathlib import Path
import random
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import re007_oracle_dispatch_115 as T  # noqa: E402

WORK = ROOT / "research" / "work-items" / "RE-007-oracle-update-dispatch-115"


def pack_date(year, month, day):
    ordinal = datetime.date(year, month, day).timetuple().tm_yday
    return (year << 13 | ordinal << 4 | 0xA) & T.M32


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = T.load_image()
        cls.rig = T.Rig(cls.image)


class BinaryIdentity(Base):
    def test_digest_is_checked(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = Path(tmp) / "blob"
            fake.write_bytes(b"not the node binary")
            with self.assertRaises(T.EvidenceError):
                T.load_image(fake)

    def test_member_extents_come_from_the_bytes(self):
        sizes = {va: self.image.exact_fde(va)[1] - va for va in T.MEMBERS}
        self.assertEqual(sizes[0x2753B90], 820)
        self.assertEqual(sum(sizes.values()), 9233)

    def test_foreign_address_is_not_a_function_start(self):
        with self.assertRaises(T.EvidenceError):
            self.image.exact_fde(0x2753B91)

    def test_panic_literals_match_the_model_constants(self):
        rows = {(reg, target) for reg, _, target in T.panic_literals(self.image)}
        for pair in (T.PANIC_ROOT["dex"], T.PANIC_ROOT["book"]):
            self.assertIn(("rdi", pair[0]), rows)
            self.assertIn(("rcx", pair[1]), rows)
            self.assertIn(("r8", pair[2]), rows)

    def test_pins_are_found(self):
        for fn, name, pattern, matches, addresses, meaning in T.pin_rows(self.image):
            self.assertGreaterEqual(matches, 1, name)


class ModelsAgainstBytes(Base):
    def run_kind(self, kind, count):
        for index in range(count):
            ok, label, trace = T.CHECKS[kind](self.rig, T.case_rng(kind, index))
            self.assertTrue(ok, (kind, index, label))

    def test_root(self):
        self.run_kind("root", 300)

    def test_body(self):
        self.run_kind("body", 600)

    def test_small_drop(self):
        self.run_kind("small", 150)

    def test_event_vector_drop(self):
        self.run_kind("events", 150)

    def test_enum_drop(self):
        self.run_kind("enum", 500)

    def test_every_body_path_is_reached(self):
        seen = set()
        for index in range(1500):
            seen.add(T.check_body(self.rig, T.case_rng("body", index))[1])
        for path in ("classify-reject", "limit-reject", "validate-error", "apply-ok", "apply-days-fallback",
                     "apply-range-fallback", "event-queued", "event-queued-grow"):
            self.assertIn(path, seen)


class Arithmetic(unittest.TestCase):
    def test_millis_match_the_calendar(self):
        rnd = random.Random(5)
        for _ in range(400):
            year = rnd.randint(1970, 2100)
            month, day = rnd.randint(1, 12), rnd.randint(1, 28)
            secs, nanos = rnd.randint(0, 86399), rnd.randint(0, 999999999)
            expected = (int((datetime.datetime(year, month, day) - datetime.datetime(1970, 1, 1)).total_seconds()) + secs) * 1000 + nanos // 1000000
            self.assertEqual(T.days_millis(pack_date(year, month, day), secs, nanos), expected)

    def test_epoch_and_before_epoch(self):
        self.assertEqual(T.days_millis(pack_date(1970, 1, 1), 0, 0), 0)
        self.assertEqual(T.days_millis(pack_date(2000, 1, 1), 0, 0), 946684800000)
        self.assertEqual(T.days_millis(pack_date(1969, 12, 31), 10, 0), 0)  # negative values clamp to zero

    def test_wrong_epoch_constant_is_visible(self):
        date = pack_date(2024, 5, 6)
        self.assertNotEqual(T.days_millis(date, 0, 0, ("epoch",)), T.days_millis(date, 0, 0))

    def test_ring_descriptor_inline_mode(self):
        fx = T.Fixture()
        fx.q(T.STATE + 0x38, T.NICHE)
        fx.q(T.STATE + 0x40, 0)
        self.assertEqual(T.ring_descriptor(fx, T.STATE)[:3], [0, 0, 0])

    def test_enum_handler_table_decodes(self):
        tables = T.decode_tables(T.load_image())
        self.assertEqual(T.handler_for_tag(0x7E, tables), 0x42320FD)
        self.assertEqual(T.handler_for_tag(0x105, tables), 0x4232130)
        self.assertEqual(T.handler_for_tag(0x1FF, tables), 0x423228A)
        self.assertEqual(T.handler_for_tag(0x160, tables), "sub160")


class NegativeControls(Base):
    def test_model_mutants_are_caught(self):
        for kind, flag in (("root", "dex_div"), ("root", "asset_stride"), ("body", "wrap"), ("body", "limit_cmp"),
                           ("small", "second_niche_free"), ("events", "event_size"), ("enum", "scale16")):
            self.assertGreaterEqual(T.first_mismatch(kind, 800, (flag,), rig=self.rig), 0, flag)

    def test_corrupted_bytes_are_caught(self):
        start, data = T.fn_bytes(self.image, T.ROOT_FN)
        where = start + T.find_all(data, T.p32(0x510))[0]
        patched = {where: self.image.blob[self.image.offset(where)] ^ 1}
        self.assertGreaterEqual(T.first_mismatch("root", 300, patches=patched, image=self.image), 0)
        start, data = T.fn_bytes(self.image, T.BODY_FN)
        where = start + T.find_all(data, b"\x66\xc7\x03" + T.p16(0xD2))[0] + 3
        patched = {where: self.image.blob[self.image.offset(where)] ^ 1}
        self.assertGreaterEqual(T.first_mismatch("body", 600, patches=patched, image=self.image), 0)

    def test_unmutated_models_have_no_mismatch(self):
        for kind in ("root", "body", "small", "events", "enum"):
            self.assertEqual(T.first_mismatch(kind, 150, rig=self.rig), -1, kind)

    def test_out_of_range_asset_id_panics(self):
        fx, _ = T.root_fixture(random.Random(3))
        arg = bytearray(fx.get(T.ARG, 0x58))
        arg[0x38:0x40] = T.p64(10000 * 40)
        fx.put(T.ARG, bytes(arg))
        status, trace, info = T.model_root(fx)
        self.assertEqual(status, "panic:panic_msg")
        self.assertEqual(T.u64(arg, 0x38) // 10000, 40)


class Evidence(Base):
    def test_regeneration_matches_the_committed_files(self):
        measure = json.loads((WORK / "measure.json").read_text())
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "work"
            self.assertEqual(T.generate(out)["cases"], measure["cases"])
            for path in sorted(out.iterdir()):
                self.assertEqual(path.read_bytes(), (WORK / path.name).read_bytes(), path.name)
        self.assertEqual(measure["negative_detected"] + measure["equivalent"], measure["negative_controls"])
        self.assertGreaterEqual(measure["negative_controls"], 30)
        self.assertGreaterEqual(measure["cases"], 10000)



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
        self.assertEqual(T.fdiv(1.0, 2.0), 0.5)
        self.assertEqual(T.sse_arith('add', 0, 0), 0)
        self.assertEqual(T.to_float(0), 0.0)
        self.assertEqual(T.to_bits(1.0), 0x3FF0000000000000)
        self.assertEqual(T.u16(b'\x01\x00', 0), 1)
        self.assertEqual(T.u32(b'\x01\x00\x00\x00', 0), 1)
        self.assertEqual(T.u64(b'\x01' + bytes(7), 0), 1)
        self.assertEqual(T.p64(1), b'\x01' + bytes(7))
        self.assertEqual(T.p16(1), b'\x01\x00')
        self.assertEqual(T.p32(1), b'\x01\x00\x00\x00')
        self.assertEqual(T.sext(0xFF, 8), -1)
        self.assertEqual(T.find_all(b'aa', b'a'), [0, 1])
        for fn, args in ((T.fdiv, (Real(1.0), 2.0)),
                         (T.fdiv, (1.0, True)),
                         (T.sse_arith, (Text('add'), 0, 0)),
                         (T.sse_arith, ('add', Va(0), 0)),
                         (T.sse_arith, ('add', 0, True)),
                         (T.to_float, (True,)),
                         (T.to_bits, (True,)),
                         (T.to_bits, (Real(1.0),)),
                         (T.u16, (Blob(b'\x01\x00'), 0)),
                         (T.u16, (b'\x01\x00', True)),
                         (T.u32, (Blob(b'\x01\x00\x00\x00'), 0)),
                         (T.u32, (b'\x01\x00\x00\x00', Va(0))),
                         (T.u64, (Blob(b'\x01' + bytes(7)), 0)),
                         (T.u64, (b'\x01' + bytes(7), True)),
                         (T.p64, (True,)),
                         (T.p16, (Va(1),)),
                         (T.p32, (True,)),
                         (T.sext, (True, 8)),
                         (T.sext, (1, True)),
                         (T.find_all, (Blob(b'aa'), b'a')),
                         (T.find_all, (b'aa', Blob(b'a')))):
            with self.assertRaisesRegex(ValueError, 'exact'):
                fn(*args)

class SpecDomainTests(unittest.TestCase):
    """Out-of-domain inputs must be refused, not aliased or crashed on incidentally."""

    def tables(self):
        a = [0x423228A] * T.TABLE_A[1]
        a[0x7E - T.TABLE_A[2]] = 0x42320FD
        b = [0x423228A] * T.TABLE_B[1]
        b[0x105 - T.TABLE_B[2]] = 0x4232130
        return (a, b, [0x423228A] * 7, [0x423228A] * 0x24)

    def cfg(self):
        return {"classify": 0, "count": 0, "validate_out": bytes(0x70), "f64_bits": 0,
                "secs": 0, "nanos": 0, "time_out": bytes(16), "days_ret": 0,
                "record_out": bytes(0x78), "const_default": bytes(12), "body_out": b""}

    def test_sse_and_float_domains(self):
        self.assertEqual(T.sse_arith("div", T.to_bits(6.0), T.to_bits(3.0)), T.to_bits(2.0))
        for fn, args in ((T.sse_arith, ("bogus", 0, 0)), (T.sse_arith, ("", 0, 0)),
                         (T.sse_arith, ("add", -1, 0)), (T.sse_arith, ("add", 1 << 64, 0)),
                         (T.to_float, (1 << 64,)), (T.to_float, (-1,)),
                         (T.to_bits, (10 ** 400,)), (T.fdiv, (10 ** 400, 1.0))):
            with self.assertRaises(ValueError):
                fn(*args)

    def test_word_reads_and_sext_domains(self):
        self.assertEqual(T.u64(b"\x01" + bytes(7), 0), 1)
        for fn, args in ((T.u64, (b"\x01", 0)), (T.u64, (bytes(8), -1)), (T.u32, (b"", 0)),
                         (T.u16, (b"\x01\x00", 2)), (T.sext, (1, 0)), (T.sext, (1, -8))):
            with self.assertRaises(ValueError):
                fn(*args)

    def test_days_millis_domain(self):
        date = pack_date(2024, 5, 6)
        self.assertGreater(T.days_millis(date, 0, 0), 0)
        for args in ((date, -1, 0), (date, 0, 1 << 32), (1 << 32, 0, 0), (date, True, 0),
                     (date, 1.5, 0), (date, 0, 0, "epoch"), (date, 0, 0, ("bogus",))):
            with self.assertRaises(ValueError):
                T.days_millis(*args)

    def test_tag_and_rng_domains(self):
        self.assertEqual(T.handler_for_tag(0x7E, self.tables()), 0x42320FD)
        for tag in (-1, 0x10000, True, 1.5):
            with self.assertRaises(ValueError):
                T.handler_for_tag(tag, self.tables())
        with self.assertRaises(ValueError):
            T.handler_for_tag(0x7E, ([], [], [], []))
        for kind, index in (("bogus", 0), ("root", -1), ("root", 1.5), ("root", True)):
            with self.assertRaises(ValueError):
                T.case_rng(kind, index)

    def test_first_mismatch_domains(self):
        for args in (("root", -5), ("bogus", 5), ("root", 2.5)):
            with self.assertRaises(ValueError):
                T.first_mismatch(*args, rig=object())
        with self.assertRaises(ValueError):
            T.first_mismatch("root", 0, ("bogus",), rig=object())
        with self.assertRaises(ValueError):
            T.first_mismatch("root", 0)

    def test_fixture_domains(self):
        fx = T.Fixture()
        fx.put(T.H, b"12345678")
        self.assertEqual(fx.get(T.H, 8), b"12345678")
        with self.assertRaises(ValueError):
            fx.put(T.H - 8, b"12345678")
        with self.assertRaises(ValueError):
            fx.put(T.H + T.USED - 4, b"12345678")
        with self.assertRaises(ValueError):
            fx.put(T.H, "text")
        with self.assertRaises(ValueError):
            fx.get(T.H, -1)
        with self.assertRaises(ValueError):
            fx.gq(T.H - 8)

    def test_model_domains(self):
        fx = T.body_fixture(random.Random(7))
        for mutate in ({"classify": 9.5}, {"validate_out": b"\x01"}, {"count": -1}):
            cfg = self.cfg()
            cfg.update(mutate)
            with self.assertRaises(ValueError):
                T.model_body(fx, cfg)
        cfg = self.cfg()
        del cfg["count"]
        with self.assertRaises(ValueError):
            T.model_body(fx, cfg)
        with self.assertRaises(ValueError):
            T.model_body(fx, self.cfg(), ("bogus",))
        with self.assertRaises(ValueError):
            T.model_root(T.root_fixture(random.Random(3))[0], "dex_div")
        with self.assertRaises(ValueError):
            T.model_small_drop(T.small_fixture(random.Random(3))[0], T.ARG, ("bogus",))
        with self.assertRaises(ValueError):
            T.model_events_drop(T.events_fixture(random.Random(3))[0], T.EVV, ("bogus",))
        with self.assertRaises(ValueError):
            T.model_enum_drop(T.enum_fixture(random.Random(5), 0x105), T.ARG, self.tables(), ("bogus",))

    def test_misc_domains(self):
        with self.assertRaises(ValueError):
            T.elem_defined(b"short")
        with self.assertRaises(ValueError):
            T.elem_defined("x" * 0x2B8)
        with self.assertRaises(ValueError):
            T.enum_fixture(random.Random(1), 0x100C0)
        with self.assertRaises(ValueError):
            T.enum_fixture(random.Random(1), -1)
        with self.assertRaises(ValueError):
            T.free_if(T.Fixture(), T.ARG, T.ARG, nonzero_only="yes")
        fx = T.Fixture()
        self.assertEqual(T.free_if(fx, T.ARG, T.ARG, nonzero_only=False), [("dealloc", 0, 0, 0)])
        with self.assertRaises(ValueError):
            T.Machine(None, {0x1000: 999})
        with self.assertRaises(ValueError):
            T.Machine(None, {"x": 1})
        with self.assertRaises(ValueError):
            T.body_path(5, [], {}, self.cfg())
        with self.assertRaises(T.EvidenceError):
            T.Image("junk")
        mem = T.Memory(None)
        with self.assertRaises(ValueError):
            mem.reset(-5)
        with self.assertRaises(T.Halt):
            mem.bytes_at(float(T.STACK_TOP - 8), 8)



class DeletedFieldControls(unittest.TestCase):
    def test_deleted_fields_refuse_before_mutating(self):
        # del mem.heap crashed reset() with AttributeError only
        # after the stack had already been refilled.
        mem = T.Memory(None)
        mem.stack[0] = 0
        del mem.heap
        with self.assertRaises(ValueError):
            mem.reset()
        self.assertEqual(mem.stack[0], 0)
        mem = T.Memory(None)
        del mem.statics
        with self.assertRaises(ValueError):
            mem.read(T.HEAP_BASE, 8)
        mem = T.Memory(None)
        mem.write(T.HEAP_BASE, 8, 0x1122334455667788)
        self.assertEqual(mem.read(T.HEAP_BASE, 8), 0x1122334455667788)


class Surrogate0045Test(unittest.TestCase):
    def test_refuses_surrogate_text_0045(self):
        # An exact str holding a lone surrogate passed the type
        # gate, so the refusal carried text that cannot be
        # written as UTF-8 instead of refusing the text itself.
        import re007_oracle_dispatch_115 as _mod0045
        one = _mod0045.to_bits(1.0)
        two = _mod0045.to_bits(2.0)
        with self.assertRaisesRegex(ValueError, "UTF-8"):
            _mod0045.sse_arith('\ud800', one, two)
        self.assertEqual(_mod0045.sse_arith('add', one, two),
                         _mod0045.to_bits(3.0))
if __name__ == "__main__":
    unittest.main()
