import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import re11_storage_warm115 as t  # noqa: E402


class StorageWarm115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = t.Image(t.BINARY.read_bytes())
        t.EMPTY_CTRL = cls.image.word(t.TEMPLATE)
        t.SEED_AT = cls.image.word(t.SEED_GOT)
        cls.cases = t.all_cases()

    def detected(self, mut=frozenset(), override=None):
        # scan the full case list until the first mismatch, so rare paths are not sampled away
        _, bad, _ = t.evaluate(self.image, override=override, mut=mut, stop_on_first=True, cases=self.cases)
        return bad > 0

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
        self.assertEqual(consts["slots"]["sload"]["target"], "0x4e33680")
        self.assertEqual(consts["slots"]["byte_hasher"]["target"], "0x1770830")
        self.assertEqual(consts["slots"]["storage_reserve"]["target"], "0x3ee1680")
        self.assertEqual(consts["slots"]["journal_grow"]["target"], "0x43bc980")
        self.assertEqual(consts["functions"]["0x4e33680"]["fde_end"], "0x4e33eec")
        self.assertEqual(consts["functions"]["0x2977910"]["fde_end"], "0x2977cc4")
        differing = [r for r in consts["twin_rip_operands"] if not r["same_target"]]
        self.assertEqual([(r["slot_target_a"], r["slot_target_b"]) for r in differing], [("0x4e33680", "0x433bcf0")])
        self.assertEqual(sorted(decoded), sorted(t.FUNCS))

    def test_sample_matches(self):
        _, bad, _ = t.evaluate(self.image, cases=self.cases[::17])
        self.assertEqual(bad, 0)

    def test_rejects_changed_check_byte(self):
        data = bytearray(self.image.data)
        img = t.Image(bytes(data), check=False)
        sec = img.text
        data[0x4e33e27 - sec["address"] + sec["offset"]] = 0x0a
        with self.assertRaises(t.ToolError):
            t.static_evidence(t.Image(bytes(data), check=False))

    def test_model_mutants_detected(self):
        for name in t.MODEL_MUTANTS:
            with self.subTest(name=name):
                self.assertTrue(self.detected(mut=frozenset([name])))

    def test_code_mutants_detected(self):
        for va, byte, _ in t.BYTE_MUTANTS:
            with self.subTest(va=hex(va)):
                self.assertNotEqual(self.image.code(va, 1)[0], byte)
                self.assertTrue(self.detected(override={va: byte}))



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
        self.assertEqual(t.fold(1, 1), 1)
        self.assertEqual(t.rol(1, 1), 2)
        self.assertEqual(t.w64(b'\x01' + bytes(7), 0), 1)
        self.assertEqual(t.full_cap(7), 7)
        self.assertEqual(t.full_cap(15), 14)
        self.assertEqual(t.cap_to_buckets(3), 4)
        self.assertEqual(t.cap_to_buckets(7), 8)
        self.assertEqual(t.grow_cap(1), 4)
        self.assertEqual(t.grow_cap(8), 16)
        _addr, _key, _g = bytes(range(20)), bytes(range(32)), [1, 2, 3, 4, 5, 6]
        self.assertEqual(t.hash_addr(_addr, 1, 7), t.hash_addr(bytearray(_addr), 1, 7))
        self.assertEqual(t.hash_slot_key(_key, 3, 7), t.hash_slot_key(bytearray(_key), 3, 7))
        self.assertEqual(t.key_limbs(_key), _key[::-1])
        self.assertIsNone(t.bytes_hash(bytes(8), 1, _g))
        self.assertEqual(t.bytes_hash(_key, 1, _g), t.bytes_hash(bytearray(_key), 1, tuple(_g)))
        self.assertEqual(t.hash_u256(_key, 1, _g), t.hash_u256(bytearray(_key), 1, tuple(_g)))
        for fn, args in ((t.put, (Buf(bytearray(4)), 0, 2, 1)),
                         (t.put, (bytearray(4), True, 2, 1)),
                         (t.put, (bytearray(4), 0, Va(2), 1)),
                         (t.put, (bytearray(4), 0, 2, Va(1))),
                         (t.u, (Blob(b'\x34\x12'), 0, 2)),
                         (t.u, (b'\x34\x12', Va(0), 2)),
                         (t.fold, (True, 1)),
                         (t.fold, (1, Va(1))),
                         (t.rol, (True, 1)),
                         (t.rol, (1, Va(1))),
                         (t.w64, (Blob(bytes(8)), 0)),
                         (t.w64, (bytes(8), Va(0))),
                         (t.full_cap, (True,)),
                         (t.full_cap, (Va(7),)),
                         (t.cap_to_buckets, (True,)),
                         (t.cap_to_buckets, (Va(3),)),
                         (t.grow_cap, (True,)),
                         (t.grow_cap, (Va(8),)),
                         (t.bytes_hash, (Blob(bytes(32)), 1, [1, 2, 3, 4, 5, 6])),
                         (t.bytes_hash, (bytes(32), True, [1, 2, 3, 4, 5, 6])),
                         (t.bytes_hash, (bytes(32), 1, [True, 2, 3, 4, 5, 6])),
                         (t.bytes_hash, (bytes(32), 1, [1, 2, 3, 4, 5, 6], [])),
                         (t.hash_u256, (Blob(bytes(32)), 1, [1, 2, 3, 4, 5, 6])),
                         (t.hash_u256, (bytes(32), Va(1), [1, 2, 3, 4, 5, 6])),
                         (t.hash_u256, (bytes(32), 1, [1, 2, 3, 4, 5, 6], [])),
                         (t.hash_addr, (Blob(bytes(20)), 1, 7)),
                         (t.hash_addr, (bytes(20), True, 7)),
                         (t.hash_addr, (bytes(20), 1, Va(7))),
                         (t.hash_addr, (bytes(20), 1, 7, ['addr_swap'])),
                         (t.key_limbs, (Blob(bytes(32)),)),
                         (t.key_limbs, (bytes(32), [])),
                         (t.hash_slot_key, (Blob(bytes(32)), 3, 7)),
                         (t.hash_slot_key, (bytes(32), True, 7)),
                         (t.hash_slot_key, (bytes(32), 3, Va(7))),
                         (t.hash_slot_key, (bytes(32), 3, 7, []))):
            with self.assertRaisesRegex(ValueError, 'exact'):
                fn(*args)


import unittest as _ut
import importlib.util as _ilu
from pathlib import Path as _Path
_spec = _ilu.spec_from_file_location("re11_storage_warm115", _Path(__file__).resolve().parents[1] / "tools" / "re11_storage_warm115.py")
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
