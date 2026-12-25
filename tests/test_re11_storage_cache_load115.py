import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import re11_storage_cache_load115 as t  # noqa: E402


class StorageCacheLoad115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = t.Image(t.BINARY.read_bytes())
        t.prepare(cls.image)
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
        self.assertEqual(consts["slots"]["fallible_load"]["target"], "0x433bcf0")
        self.assertEqual(consts["slots"]["byte_hasher"]["target"], "0x1770830")
        self.assertEqual(consts["slots"]["storage_reserve"]["target"], "0x3ee1680")
        self.assertEqual(consts["slots"]["journal_grow"]["target"], "0x43bc980")
        self.assertEqual(consts["slots"]["free"]["target"], "0x635de30")
        self.assertEqual(consts["functions"]["0x433bcf0"]["fde_end"], "0x433c5c9")
        self.assertEqual(consts["functions"]["0x3ed6d80"]["fde_end"], "0x3ed6edc")
        self.assertEqual(consts["functions"]["0x433bcf0"]["instructions"], 524)
        self.assertEqual(sorted(decoded), sorted(t.FUNCS))

    def test_sample_matches(self):
        _, bad, _ = t.evaluate(self.image, cases=self.cases[::11])
        self.assertEqual(bad, 0)

    def test_outcome_families_present(self):
        rows, bad, _ = t.evaluate(self.image, cases=self.cases[:700])
        self.assertEqual(bad, 0)
        seen = {t.outcome(c, got).split("/")[0] + "/" + t.outcome(c, got).split("/")[1] for _, c, _, got, _ in rows}
        for want in ("warm/hit", "cold/hit", "skipped/miss", "cold/created", "cold/storage-some", "warm/acct-err"):
            self.assertIn(want, seen)

    def test_rejects_changed_check_byte(self):
        data = bytearray(self.image.data)
        sec = self.image.text
        data[0x433c4e2 - sec["address"] + sec["offset"]] = 0x0a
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
                         (t.bytes_hash, (bytes(32), 7, [True, 22])),
                         (t.bytes_hash, (bytes(32), True, [11, 22])),
                         (t.bytes_hash, (Blob(bytes(32)), 7, [11, 22])),
                         (t.hash_key, (bytes(32), 7, [True, 22])),
                         (t.hash_key, (bytes(32), 7, [11, 22], {'no_rol'})),
                         (t.hash_addr, (bytes(20), 7, 9, ['addr_swap'])),
                         (t.hash_addr, (bytes(20), 7, True)),
                         (t.hash_slot_key, (bytes(32), 7, 9, {'key_limb_swap'})),
                         (t.hash_slot_key, (Blob(bytes(32)), 7, 9))):
            with self.assertRaisesRegex(ValueError, 'exact'):
                fn(*args)


import unittest as _ut
import importlib.util as _ilu
from pathlib import Path as _Path
_spec = _ilu.spec_from_file_location("re11_storage_cache_load115", _Path(__file__).resolve().parents[1] / "tools" / "re11_storage_cache_load115.py")
TOOL_MOD = _ilu.module_from_spec(_spec)
_spec.loader.exec_module(TOOL_MOD)


class FailExactTests(_ut.TestCase):
    def test_fail_exact_str_message(self):
        for message in (123, None, b"x", ["x"]):
            with self.assertRaisesRegex(ValueError, "exact str message"):
                TOOL_MOD.fail(message)
        with self.assertRaisesRegex(Exception, "checked fact"):
            TOOL_MOD.fail("checked fact")


def _with_section_table(img):
    """import_name follows the sh_link of .dynsym, so the image needs a section header table."""
    import struct
    names = [s["name"] for s in img.secs]
    symbols, strings = names.index(".dynsym"), names.index(".dynstr")
    img.secs[symbols].setdefault("size", 24)
    img.secs[strings].setdefault("size", 8)
    for i, section in enumerate(img.secs):
        section.setdefault("type", 3 if i == strings else 1)
    data = bytearray(img.data)
    table = len(data)
    data += bytes(64 * len(names))
    struct.pack_into("<Q", data, 40, table)
    struct.pack_into("<H", data, 58, 64)
    struct.pack_into("<I", data, table + 64 * symbols + 40, strings)
    img.data = bytes(data)
    return img


class DeletedImageFieldTests(unittest.TestCase):
    def make_image(self):
        img = object.__new__(t.Image)
        data = bytearray(128)
        data[64:68] = b"foo\0"
        img.data = bytes(data)
        img.secs = [dict(name=".dynsym", offset=0), dict(name=".dynstr", offset=64)]
        img.mapped = [(0x1000, 0, 64, ".text")]
        img.relative = {0x2000: 7}
        img.imports = {0x3000: 0}
        img.text = dict(address=0x1000, offset=0, size=64)
        return _with_section_table(img)

    def test_deleted_image_fields_refused(self):
        img = self.make_image()
        self.assertEqual(img.import_name(0x3000), "foo")
        self.assertEqual(img.section_of(0x1000), (".text", 0))
        self.assertEqual(img.read(0x1000, 4), bytes(4))
        self.assertEqual(img.word(0x2000), 7)
        self.assertEqual(img.word(0x1000), 0)
        self.assertEqual(img.code(0x1000, 4), bytes(4))
        for field, call in (('data', lambda i: i.read(0x1000, 4)),
                            ('secs', lambda i: i.import_name(0x3000)),
                            ('mapped', lambda i: i.section_of(0x1000)),
                            ('relative', lambda i: i.word(0x2000)),
                            ('imports', lambda i: i.import_name(0x3000)),
                            ('text', lambda i: i.code(0x1000, 4))):
            img = self.make_image()
            delattr(img, field)
            with self.assertRaises(ValueError):
                call(img)


if __name__ == "__main__":
    unittest.main()
