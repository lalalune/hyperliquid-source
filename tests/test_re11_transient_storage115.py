import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import re11_transient_storage115 as t  # noqa: E402


class TransientStorage115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = t.Image(t.BINARY.read_bytes())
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
        self.assertEqual(consts["direct_calls"]["0x2994410"], {"0x299445c": "0x295f490"})
        self.assertEqual(consts["direct_calls"]["0x2994e90"], {"0x2994f0c": "0x2972390"})
        self.assertEqual(consts["direct_calls"]["0x295f490"], {})
        self.assertEqual(consts["functions"]["0x2994410"]["instructions"], 36)
        self.assertEqual(consts["functions"]["0x2994e90"]["instructions"], 39)
        self.assertEqual(consts["functions"]["0x295f490"]["instructions"], 132)
        slots = consts["opcode_table_slots"]
        self.assertEqual(slots["0x64414b0+0x40"], {"opcode": "0x5c", "target": "0x2994410"})
        self.assertEqual(slots["0x64421a0+0x48"], {"opcode": "0x5d", "target": "0x2994e90"})
        self.assertEqual(slots["0x64414b0+0x0"]["target"], "0x2993ff0")
        self.assertEqual(consts["hash_seed"]["target"], "0x64ffe90")
        self.assertFalse(consts["hash_seed"]["target_section_has_file_bytes"])
        self.assertEqual(sorted(decoded), sorted(t.FUNCS))

    def test_wrong_opcode_slot_rejected(self):
        saved = dict(self.image.relative)
        try:
            self.image.relative[0x64414b0 + 0x40] = 0x2994e90
            with self.assertRaises(t.ToolError):
                t.opcode_slots(self.image)
        finally:
            self.image.relative = saved

    def test_hash_examples(self):
        # with secret 0 and seed 1 the address hash reduces to one folded multiply
        addr = bytes(range(1, 21))
        a0 = int.from_bytes(addr[0:8], "little")
        a1 = int.from_bytes(addr[8:16], "little") ^ 1
        p = a0 * a1
        self.assertEqual(t.addr_hash(addr, 0, 1), (p & t.M64) ^ int.from_bytes(addr[16:20], "little") ^ (p >> 64))
        # the key hash reads all four limbs: limb 3 changes the second multiplier
        k = 5 | 7 << 64 | 11 << 128
        self.assertNotEqual(t.key_hash(k, 3, 9), t.key_hash(k | 1 << 192, 3, 9))
        self.assertEqual(t.key_hash(k, 3, 9), t.key_hash(k | 1 << 192, 3, 9, frozenset(["hash_no_k3"])))

    def test_layout_needs_an_empty_slot(self):
        with self.assertRaises(t.ToolError):
            t.layout(16, [], [], [(i, 1, b"x") for i in range(16)])

    def test_sample_matches(self):
        _, bad, _ = t.evaluate(self.image, cases=self.cases[::7])
        self.assertEqual(bad, 0)

    def test_outcome_families_present(self):
        rows, bad, _ = t.evaluate(self.image, cases=self.cases[:800])
        self.assertEqual(bad, 0)
        seen = {t.outcome(c, want, got) for _, c, want, got, _ in rows}
        for want in ("tload/not-activated", "tload/underflow", "tload/ok/value/hit", "tload/ok/value/cluster",
                     "tload/ok/zero/empty-inner", "tload/ok/zero/empty-outer", "tload/ok/zero/near-key",
                     "tload/ok/zero/near-addr", "tstore/not-activated", "tstore/static-call", "tstore/underflow",
                     "tstore/ok/write-handed-on"):
            self.assertIn(want, seen)

    def test_rejects_changed_check_byte(self):
        data = bytearray(self.image.data)
        sec = self.image.text
        data[0x2994f1c - sec["address"] + sec["offset"]] = 0x29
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
        class Mut(frozenset):
            pass
        _buf = bytearray(4)
        t.put(_buf, 0, 2, 0x1234)
        self.assertEqual(bytes(_buf), b'\x34\x12\x00\x00')
        self.assertEqual(t.u(b'\x34\x12', 0, 2), 0x1234)
        self.assertEqual(t.addr_hash(bytes(20), 1, 2), t.addr_hash(bytes(20), 1, 2))
        self.assertEqual(t.key_hash(5, 1, 2), t.key_hash(5, 1, 2))
        self.assertEqual(t.wtag(None), '-')
        self.assertEqual(t.wtag(0), '0')
        self.assertEqual(t.wtag(5), '0x5')
        for fn, args in ((t.put, (Buf(bytearray(4)), 0, 2, 1)),
                         (t.put, (bytearray(4), True, 2, 1)),
                         (t.put, (bytearray(4), 0, Va(2), 1)),
                         (t.put, (bytearray(4), 0, 2, Va(1))),
                         (t.u, (Blob(b'\x34\x12'), 0, 2)),
                         (t.u, (b'\x34\x12', Va(0), 2)),
                         (t.addr_hash, (Blob(bytes(20)), 1, 2)),
                         (t.addr_hash, (bytes(20), Va(1), 2)),
                         (t.addr_hash, (bytes(20), 1, True)),
                         (lambda: t.addr_hash(bytes(20), 1, 2, Mut()), ()),
                         (t.key_hash, (Va(5), 1, 2)),
                         (t.key_hash, (5, True, 2)),
                         (t.key_hash, (5, 1, Va(2))),
                         (lambda: t.key_hash(5, 1, 2, Mut()), ()),
                         (t.wtag, (True,)),
                         (t.wtag, (Va(5),))):
            with self.assertRaisesRegex(ValueError, 'exact'):
                fn(*args)


import unittest as _ut
import importlib.util as _ilu
from pathlib import Path as _Path
_spec = _ilu.spec_from_file_location("re11_transient_storage115", _Path(__file__).resolve().parents[1] / "tools" / "re11_transient_storage115.py")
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


class DeletedImageFieldTests(_ut.TestCase):
    def make_image(self):
        img = object.__new__(TOOL_MOD.Image)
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
