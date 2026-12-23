import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import re11_access_list115 as t  # noqa: E402


class AccessList115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = t.Image(t.BINARY.read_bytes())
        t.EMPTY_CTRL = cls.image.word(t.TEMPLATE)
        t.SEED_AT = cls.image.word(t.SEED_GOT)
        cls.loader = t.loader_cases()
        cls.direct = t.direct_cases()

    def run_loader(self, cases, mut=frozenset(), override=None):
        m = t.Machine(self.image, override)
        bad = 0
        for c in cases:
            try:
                bad += not t.compare_loader(t.loader_model(c, mut), t.run_loader(m, c))
            except t.ToolError:
                bad += 1
        return bad

    def run_direct(self, cases, mut=frozenset(), override=None):
        m = t.Machine(self.image, override)
        bad = 0
        for c in cases:
            try:
                bad += t.direct_model(c, mut) != t.run_direct(m, c)
            except t.ToolError:
                bad += 1
        return bad

    def test_wrong_digest_rejected(self):
        data = bytearray(t.BINARY.read_bytes())
        data[self.image.text["offset"] + 1] ^= 0x40
        with self.assertRaises(t.ToolError):
            t.Image(bytes(data))

    def test_code_outside_text_rejected(self):
        end = self.image.text["address"] + self.image.text["size"]
        with self.assertRaises(t.ToolError):
            self.image.code(end + 0x10, 4)
        with self.assertRaises(t.ToolError):
            self.image.code(end - 2, 4)

    def test_static_constants(self):
        consts, decoded = t.static_evidence(self.image)
        self.assertEqual(consts["slots"]["byte_hasher"]["target"], "0x1770830")
        self.assertEqual(consts["slots"]["lazy_init"]["target"], "0x1770b40")
        self.assertEqual(consts["global_seed_block"]["address"], "0x64ffe90")
        self.assertEqual(consts["global_seed_block"]["section"], ".bss")
        self.assertEqual(consts["empty_table_template"]["empty_group_bytes"], "ff" * 16)
        self.assertEqual(consts["insert_counter_constant"]["words"][1], "0xffffffffffffffff")
        self.assertEqual(consts["functions"]["0x2668a20"]["fde_end"], "0x2668e7a")
        self.assertEqual(sorted(decoded), sorted(t.FUNCS))

    def test_sample_matches(self):
        self.assertEqual(self.run_loader(self.loader[::25]), 0)
        self.assertEqual(self.run_direct(self.direct[::9]), 0)

    def test_foldhash_lengths(self):
        g = [0x1234567 * (k + 3) for k in range(6)]
        self.assertIsNone(t.bytes_hash(bytes(15), 1, g))
        for n in (16, 32, 128, 129, 256, 257, 1000):
            c = {"fn": "bytes", "data": bytes(range(256)) * 4, "seed": 99, "g": g}
            c["data"] = c["data"][:n]
            self.assertEqual(t.run_direct(t.Machine(self.image), c), t.direct_model(c))

    def test_key_byte_order(self):
        word = bytes(range(32))
        self.assertEqual(t.key_limbs(word), word[::-1])

    def test_model_mutants_detected(self):
        for name in ("map_seed_raw", "pad_zero", "seed_no_chain", "add_full", "no_bswap", "addr_swap"):
            with self.subTest(name=name):
                self.assertGreater(self.run_loader(self.loader[:60], mut=frozenset([name])), 0)
        for name in ("medium_ge32", "prefix_one", "no_rol"):
            with self.subTest(name=name):
                self.assertGreater(self.run_direct(self.direct, mut=frozenset([name])), 0)

    def test_code_mutants_detected(self):
        for va, byte in ((0x2668ac9, 0x45), (0x2668b73, 0x28), (0x2a3190f, 0x38), (0x2a3198d, 0xfe)):
            with self.subTest(va=hex(va)):
                self.assertNotEqual(self.image.code(va, 1)[0], byte)
                self.assertGreater(self.run_loader(self.loader[:60], override={va: byte}), 0)
        for va, byte in ((0x24b70a6, 0x05), (0x1770881, 0x20), (0x177099a, 0x7f)):
            with self.subTest(va=hex(va)):
                self.assertNotEqual(self.image.code(va, 1)[0], byte)
                self.assertGreater(self.run_direct(self.direct, override={va: byte}), 0)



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
        _buf = bytearray(4)
        t.put(_buf, 0, 2, 0x1234)
        self.assertEqual(bytes(_buf), b'\x34\x12\x00\x00')
        self.assertEqual(t.u(b'\x34\x12', 0, 2), 0x1234)
        self.assertEqual(t.fold(3, 5), 15)
        self.assertEqual(t.rol(1, 1), 2)
        self.assertEqual(t.rol(1 << 63, 1), 1)
        self.assertEqual(t.w64(b'\x01' + bytes(7), 0), 1)
        self.assertEqual(t.full_cap(7), 7)
        self.assertEqual(t.full_cap(16), 14)
        self.assertEqual(t.cap_to_buckets(3), 4)
        self.assertEqual(t.cap_to_buckets(14), 16)
        self.assertEqual(len(t.map_digest({'a': 1})), 16)
        for fn, args in ((t.put, (Buf(bytearray(4)), 0, 2, 1)),
                         (t.put, (bytearray(4), True, 2, 1)),
                         (t.put, (bytearray(4), 0, Va(2), 1)),
                         (t.put, (bytearray(4), 0, 2, Va(1))),
                         (t.u, (Blob(b'\x34\x12'), 0, 2)),
                         (t.u, (b'\x34\x12', True, 2)),
                         (t.u, (b'\x34\x12', 0, Va(2))),
                         (t.fold, (True, 5)),
                         (t.fold, (3, Va(5))),
                         (t.rol, (True, 1)),
                         (t.rol, (1, Va(1))),
                         (t.w64, (Blob(bytes(8)), 0)),
                         (t.w64, (bytes(8), Va(0))),
                         (t.full_cap, (True,)),
                         (t.full_cap, (Va(16),)),
                         (t.cap_to_buckets, (True,)),
                         (t.cap_to_buckets, (Va(14),)),
                         (t.map_digest, (Map({'a': 1}),))):
            with self.assertRaisesRegex(ValueError, 'exact'):
                fn(*args)

    def test_exact_hash_helpers(self):
        class Va(int):
            pass
        class Blob(bytes):
            pass
        class Seeds(list):
            pass
        class Mut(frozenset):
            pass
        self.assertIsInstance(t.bytes_hash(bytes(16), 0, [0] * 6), int)
        self.assertIsNone(t.bytes_hash(bytes(15), 0, [0] * 6))
        self.assertEqual(len(t.write_model((0, 0, 0, 0), bytes(32), [0] * 6)), 4)
        self.assertIsInstance(t.hash_u256(bytes(32), 0, [0] * 6), int)
        self.assertIsInstance(t.hash_addr(bytes(20), 0, 0), int)
        self.assertEqual(t.key_limbs(bytes(32)), bytes(32))
        for fn, args in ((t.bytes_hash, (Blob(bytes(16)), 0, [0] * 6)),
                         (t.bytes_hash, ([0] * 16, 0, [0] * 6)),
                         (t.bytes_hash, (bytes(16), True, [0] * 6)),
                         (t.bytes_hash, (bytes(16), 0, Seeds([0] * 6))),
                         (t.bytes_hash, (bytes(16), 0, [True] + [0] * 5)),
                         (lambda: t.bytes_hash(bytes(16), 0, [0] * 6, Mut()), ()),
                         (t.write_model, ([0, 0, 0, 0], bytes(32), [0] * 6)),
                         (t.write_model, ((0, 0, 0, True), bytes(32), [0] * 6)),
                         (t.hash_u256, (bytes(32), Va(0), [0] * 6)),
                         (t.hash_addr, ([0] * 20, 0, 0)),
                         (t.hash_addr, (bytes(20), True, 0)),
                         (t.key_limbs, ([0] * 32,)),
                         (lambda: t.key_limbs(bytes(32), Mut()), ())):
            with self.assertRaisesRegex(ValueError, "exact"):
                fn(*args)


import unittest as _ut
import importlib.util as _ilu
from pathlib import Path as _Path
_spec = _ilu.spec_from_file_location("re11_access_list115", _Path(__file__).resolve().parents[1] / "tools" / "re11_access_list115.py")
TOOL_MOD = _ilu.module_from_spec(_spec)
_spec.loader.exec_module(TOOL_MOD)


class FailExactTests(_ut.TestCase):
    def test_fail_exact_str_message(self):
        for message in (123, None, b"x", ["x"]):
            with self.assertRaisesRegex(ValueError, "exact str message"):
                TOOL_MOD.fail(message)
        with self.assertRaisesRegex(Exception, "checked fact"):
            TOOL_MOD.fail("checked fact")


class DeletedFieldControls(unittest.TestCase):
    def _image(self):
        img = t.Image.__new__(t.Image)
        img.data = bytes(0x100)
        img.secs = [{"name": ".dynsym", "offset": 0},
                    {"name": ".dynstr", "offset": 0x40}]
        img.mapped = [(0x1000, 0, 0x100, ".text")]
        img.relative, img.imports = {}, {0x2000: 0}
        img.text = {"address": 0x1000, "offset": 0, "size": 0x100}
        return img
    def test_deleted_image_fields_refused(self):
        self.assertEqual(self._image().section_of(0x1000), (".text", 0))
        self.assertEqual(self._image().read(0x1000, 4), bytes(4))
        self.assertEqual(self._image().word(0x1000), 0)
        self.assertEqual(self._image().code(0x1000, 4), bytes(4))
        for field, call in (("mapped", lambda i: i.section_of(0x1000)),
                            ("data", lambda i: i.read(0x1000, 4)),
                            ("mapped", lambda i: i.read(0x1000, 4)),
                            ("relative", lambda i: i.word(0x1000)),
                            ("text", lambda i: i.code(0x1000, 4)),
                            ("data", lambda i: i.code(0x1000, 4)),
                            ("secs", lambda i: i.import_name(0x2000)),
                            ("imports", lambda i: i.import_name(0x2000)),
                            ("data", lambda i: i.import_name(0x2000))):
            img = self._image()
            delattr(img, field)
            with self.assertRaises(ValueError):
                call(img)

if __name__ == "__main__":
    unittest.main()
