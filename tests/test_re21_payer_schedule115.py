import hashlib
import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import re21_payer_schedule115 as tool  # noqa: E402

PACKET = ROOT / "research" / "work-items" / "RE-021-payer-schedule-115"


class PayerSchedule115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = tool.BINARY.read_bytes()
        cls.image = tool.Image(cls.data)
        cls.fdes = tool.fde_rows(cls.image, {tool.CTOR, tool.PAYER, tool.COST})
        cls.consts, cls.listing = tool.static_evidence(cls.image, cls.fdes)

    def test_wrong_digest_is_rejected(self):
        bad = bytearray(self.data)
        bad[0x2972440] ^= 1
        with self.assertRaises(tool.ToolError):
            tool.Image(bytes(bad))

    def test_static_facts_from_bytes(self):
        self.assertEqual(self.fdes[tool.CTOR], (0x5be2560, 0x5be29c7))
        self.assertEqual(self.fdes[tool.PAYER], (0x2973440, 0x29738de))
        self.assertEqual(self.consts["relocated_slots"]["memset"]["import"], "memset")
        self.assertEqual(self.consts["relocated_slots"]["panic_mul_overflow"]["target"], "0x1681dc0")
        self.assertTrue(self.consts["unwrap_message"]["text"].startswith("effective balance is always smaller"))
        imms = {(r["fn"], r["insn"]): r["imm"] for r in self.consts["compare_immediates"]}
        self.assertEqual(imms[("ctor", "0x5be287e")], "0xc")
        self.assertEqual(imms[("payer", "0x2973524")], "0x3")

    def test_unsupported_and_out_of_range(self):
        with self.assertRaises(tool.ToolError):
            tool.decode(bytes([0xd9, 0xee]) + bytes(14), 0)  # x87 is outside the supported subset
        with self.assertRaises(tool.ToolError):
            self.image.read(0x10, 8)  # below every file-backed section
        with self.assertRaises(tool.ToolError):
            tool.fde_rows(self.image, {tool.PAYER + 1})
        m = tool.Machine(self.image)
        with self.assertRaises(tool.ToolError):
            m.store(0x1234, 8, 0)  # not a writable region

    def test_reference_values(self):
        w = tool.schedule_words(13)
        self.assertEqual((w[0xf0], w[0xf8], w[0x100], w[0x108], w[0x120], w[0x128], w[0xe8]),
                         (4, 4, 10, 21000, 21000, 32000, 25000))
        self.assertEqual(tool.cost(w, tool.BLAKE_INPUT, False, 0, 0, 0), [21876, 0, 0, 23190])
        tx = tool.tx_bytes(21000, 10, 5, 0)
        self.assertEqual(tool.payer(210004, tx, tool.ctx_bytes())["tag"], 6)
        self.assertEqual(tool.payer(210005, tx, tool.ctx_bytes())["value"], 5)

    def test_real_code_matches_model_and_controls_are_detected(self):
        result = tool.evaluate(self.image, consts=self.consts)
        self.assertEqual(result["bad"], 0)
        self.assertEqual(len(result["modes"]), 257)
        self.assertGreater(len(result["payer"]), 3000)
        self.assertEqual(len(result["compose"]), 256 * len(tool.COMPOSE_INPUTS))
        for name in ("mode14-as-13", "aux-unsaturated", "clamp-missing", "cost-uses-mode13"):
            self.assertEqual(tool.evaluate(self.image, mut=frozenset([name]), consts=self.consts,
                                           stop_on_first=True)["bad"], 1, name)
        for va, x in tool.CODE_MUTANTS[:1] + tool.CODE_MUTANTS[6:7]:
            old = self.image.code(va, 1)[0]
            self.assertEqual(tool.evaluate(self.image, override={va: old ^ x}, consts=self.consts,
                                           stop_on_first=True)["bad"], 1)

    def test_packet_files_regenerate_byte_for_byte(self):
        with tempfile.TemporaryDirectory() as tmp:
            tool.generate(tmp)
            produced = sorted(p.name for p in pathlib.Path(tmp).iterdir())
            for name in produced:
                self.assertEqual(hashlib.sha256((pathlib.Path(tmp) / name).read_bytes()).hexdigest(),
                                 hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), name)
            manifest = (PACKET / "MANIFEST.sha256").read_text(encoding='utf-8').split()
            self.assertEqual(sorted(manifest[1::2]), sorted(produced + ["README.md"]))
            for digest, name in zip(manifest[0::2], manifest[1::2]):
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
        class Mut(frozenset):
            pass
        _buf = bytearray(4)
        tool.put(_buf, 0, 2, 0x1234)
        self.assertEqual(tool.u(bytes(_buf), 0, 2), 0x1234)
        self.assertEqual(tool.schedule_words(13)[0x00], 1)
        self.assertEqual(len(tool.schedule_bytes(13)), tool.SCHED_SIZE)
        self.assertEqual(tool._chk(5, 0x10, 'mul'), 5)
        self.assertEqual(tool.cost(tool.schedule_words(13), tool.BLAKE_INPUT, False, 0, 0, 0), [21876, 0, 0, 23190])
        _tx = tool.tx_bytes(21000, 10, 5, 0)
        self.assertEqual(tool.payer(210005, _tx, tool.ctx_bytes())['value'], 5)
        for fn, args in ((tool.put, (Buf(bytearray(4)), 0, 2, 1)),
                         (tool.put, (bytearray(4), True, 2, 1)),
                         (tool.u, (Blob(b'\x34\x12'), 0, 2)),
                         (tool.u, (b'\x34\x12', Va(0), 2)),
                         (tool.schedule_words, (Va(13),)),
                         (lambda: tool.schedule_words(13, Mut()), ()),
                         (tool.schedule_bytes, (True,)),
                         (tool._chk, (Va(5), 0x10, 'mul')),
                         (tool._chk, (5, 0x10, Text('mul'))),
                         (lambda: tool.cost(Map(tool.schedule_words(13)), tool.BLAKE_INPUT, False, 0, 0, 0), ()),
                         (lambda: tool.cost(tool.schedule_words(13), Blob(tool.BLAKE_INPUT), False, 0, 0, 0), ()),
                         (lambda: tool.cost(tool.schedule_words(13), tool.BLAKE_INPUT, Va(0), 0, 0, 0), ()),
                         (tool.payer, (Va(210005), _tx, tool.ctx_bytes())),
                         (lambda: tool.payer(210005, Blob(_tx), tool.ctx_bytes()), ()),
                         (tool.tx_bytes, (Va(21000), 10, 5, 0)),
                         (lambda: tool.ctx_bytes(Va(0)), ())):
            with self.assertRaisesRegex(ValueError, 'exact'):
                fn(*args)


import unittest as _ut
import importlib.util as _ilu
from pathlib import Path as _Path
_spec = _ilu.spec_from_file_location("re21_payer_schedule115", _Path(__file__).resolve().parents[1] / "tools" / "re21_payer_schedule115.py")
TOOL_MOD = _ilu.module_from_spec(_spec)
_spec.loader.exec_module(TOOL_MOD)


class FailExactTests(_ut.TestCase):
    def test_fail_exact_str_message(self):
        for message in (123, None, b"x", ["x"]):
            with self.assertRaisesRegex(ValueError, "exact str message"):
                TOOL_MOD.fail(message)
        with self.assertRaisesRegex(Exception, "checked fact"):
            TOOL_MOD.fail("checked fact")

import struct as _struct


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


class DeletedFieldControls(unittest.TestCase):
    def _image(self):
        img = tool.Image.__new__(tool.Image)
        data = bytearray(0x100)
        _struct.pack_into("<I", data, 0, 0)
        data[16:20] = b"foo\0"
        _struct.pack_into("<Q", data, 0x40, 0x1122334455667788)
        img.data = bytes(data)
        img.secs = [{"name": ".dynsym", "offset": 0},
                    {"name": ".dynstr", "offset": 16},
                    {"name": ".text", "address": 0x1000, "offset": 0, "size": 0x100}]
        img.mapped = [(0x1000, 0, 0x100, ".text")]
        img.relative, img.imports = {}, {0x2000: 0}
        img.text = img.secs[2]
        return _with_section_table(img)

    def test_deleted_image_fields_refused(self):
        img = self._image()
        self.assertEqual(img.import_name(0x2000), "foo")
        self.assertEqual(img.section_of(0x1000), (".text", 0))
        self.assertEqual(img.read(0x1000, 4), img.data[:4])
        self.assertEqual(img.word(0x1040), 0x1122334455667788)
        self.assertEqual(img.code(0x1000, 4), img.data[:4])
        for field, call in (("secs", lambda i: i.import_name(0x2000)),
                            ("imports", lambda i: i.import_name(0x2000)),
                            ("data", lambda i: i.import_name(0x2000)),
                            ("mapped", lambda i: i.section_of(0x1000)),
                            ("data", lambda i: i.read(0x1000, 4)),
                            ("mapped", lambda i: i.read(0x1000, 4)),
                            ("relative", lambda i: i.word(0x1040)),
                            ("text", lambda i: i.code(0x1000, 4)),
                            ("data", lambda i: i.code(0x1000, 4))):
            img = self._image()
            delattr(img, field)
            with self.assertRaises(ValueError):
                call(img)


if __name__ == "__main__":
    unittest.main()
