import hashlib
import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import re21_caller_deduct115 as tool  # noqa: E402

PACKET = ROOT / "research" / "work-items" / "RE-021-caller-deduct-115"
M64 = tool.M64


def base_case(**kw):
    c = {"skip_code": 0, "code": (0, 0), "skip_nonce": 0, "tx_nonce": 5, "nonce": 5,
         "balance": 1000, "payer": (tool.OK_TAG, 400), "flags": 0, "kind": 1,
         "address": bytes(range(1, 21)), "cap": 1, "len": 1}
    c.update(kw)
    return c


class CallerDeduct115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = tool.BINARY.read_bytes()
        cls.image = tool.Image(cls.data)
        cls.consts, cls.rows = tool.static_evidence(cls.image)

    def test_wrong_digest_is_rejected(self):
        bad = bytearray(self.data)
        bad[0x29a1d84] ^= 1
        with self.assertRaises(tool.ToolError):
            tool.Image(bytes(bad))

    def test_static_facts_from_bytes(self):
        a, b = self.consts["drivers"]["A"], self.consts["drivers"]["B"]
        self.assertEqual(a["fde"][0], "0x29a1290")
        self.assertIn(["0x29a1d84", "0x2973440"], a["calls"])
        self.assertIn(["0x2963553", "0x2973440"], b["calls"])
        self.assertEqual([t for _, t in a["journal_tag_stores"]], [2, 3, 2, 6])
        self.assertEqual([t for _, t in b["journal_tag_stores"]], [2, 3, 2, 6])
        self.assertEqual(sum(1 for c in a["calls"] if c[1].startswith("slot")), 4)
        self.assertEqual(self.consts["journal_entry_stride"], 0x58)

    def test_out_of_range_and_unsupported(self):
        t = self.image.text
        with self.assertRaises(tool.ToolError):
            self.image.code(t["address"] + t["size"] + 0x100, 4)
        with self.assertRaises(tool.ToolError):
            self.image.read(0x10, 8)
        with self.assertRaises(tool.ToolError):
            tool.decode(bytes([0xd9, 0xee]) + bytes(14), 0)
        with self.assertRaises(tool.ToolError):
            tool.fde_of(self.image, 0x10)

    def test_reference_values(self):
        out = tool.model(base_case())
        self.assertEqual(out[0], "ok")
        self.assertEqual([t for t, _ in out[3]], [2, 3, 6])
        self.assertEqual((out[4], out[5], out[6]), (400, 6, 4))
        self.assertEqual(tool.model(base_case(tx_nonce=6))[:2], ("reject", 9))
        self.assertEqual(tool.model(base_case(tx_nonce=4))[:2], ("reject", 10))
        self.assertEqual(tool.model(base_case(tx_nonce=M64, nonce=M64))[:2], ("reject", 8))
        self.assertEqual(tool.model(base_case(code=(3, 0)))[:2], ("reject", 5))
        self.assertEqual(tool.model(base_case(code=(3, 1)))[0], "ok")
        sat = tool.model(base_case(tx_nonce=M64, nonce=M64, skip_nonce=1))
        self.assertEqual((sat[5], [t for t, _ in sat[3]]), (M64, [2, 3]))

    def test_real_code_matches_model_on_reference_cases(self):
        m = tool.Fragment(self.image)
        for driver in tool.DRIVERS:
            for c in (base_case(), base_case(tx_nonce=6), base_case(code=None),
                      base_case(payer=(6, 0)), base_case(skip_nonce=1, tx_nonce=0, nonce=M64)):
                self.assertEqual(tool.run_case(m, driver, c), tool.expected(driver, c), (driver, c))

    def test_controls_are_detected(self):
        for name in ("swap_9_10", "bump_wraps", "journal_new_balance", "touch_always"):
            for driver in tool.DRIVERS:
                _, bad, _ = tool.evaluate(self.image, driver, mut=frozenset([name]), stop_on_first=True)
                if bad:
                    break
            self.assertEqual(bad, 1, name)
        driver, va, byte, _ = tool.BYTE_MUTANTS[0]
        _, bad, _ = tool.evaluate(self.image, driver, override={va: byte}, stop_on_first=True)
        self.assertEqual(bad, 1)

    def test_packet_files_regenerate_byte_for_byte(self):
        with tempfile.TemporaryDirectory() as tmp:
            summary = tool.generate(pathlib.Path(tmp))
            self.assertEqual(summary["mismatches"], 0)
            nc = summary["negative_controls"]
            self.assertEqual(nc["detected"], nc["total"])
            produced = sorted(p.name for p in sorted(pathlib.Path(tmp).iterdir()))
            for name in produced:
                self.assertEqual(hashlib.sha256((pathlib.Path(tmp) / name).read_bytes()).hexdigest(),
                                 hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), name)
            manifest = (PACKET / "MANIFEST.sha256").read_text().split()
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
        _buf = bytearray(4)
        tool.put(_buf, 0, 2, 0x1234)
        self.assertEqual(bytes(_buf), b'\x34\x12\x00\x00')
        self.assertEqual(tool.u(b'\x34\x12', 0, 2), 0x1234)
        self.assertEqual(tool.grow_count(0, 4, 1), 0)
        self.assertEqual(tool.grow_count(4, 4, 1), 1)
        self.assertEqual(tool.entry_bytes(2, None, bytes(20))[0], 2)
        self.assertEqual(len(tool.entry_bytes(3, 7, bytes(20))), tool.ENTRY)
        self.assertEqual(len(tool.old_entry(0)), tool.ENTRY)
        for fn, args in ((tool.put, (Buf(bytearray(4)), 0, 2, 1)),
                         (tool.put, (bytearray(4), True, 2, 1)),
                         (tool.put, (bytearray(4), 0, Va(2), 1)),
                         (tool.put, (bytearray(4), 0, 2, Va(1))),
                         (tool.u, (Blob(b'\x34\x12'), 0, 2)),
                         (tool.u, (b'\x34\x12', Va(0), 2)),
                         (tool.grow_count, (True, 4, 1)),
                         (tool.grow_count, (0, Va(4), 1)),
                         (lambda: tool.grow_count(0, 4, 1, Va(0)), ()),
                         (tool.entry_bytes, (Va(2), None, bytes(20))),
                         (tool.entry_bytes, (2, None, Blob(bytes(20)))),
                         (tool.entry_bytes, (3, Va(7), bytes(20))),
                         (tool.old_entry, (True,)),
                         (tool.old_entry, (Va(0),))):
            with self.assertRaisesRegex(ValueError, 'exact'):
                fn(*args)


import unittest as _ut
import importlib.util as _ilu
from pathlib import Path as _Path
_spec = _ilu.spec_from_file_location("re21_caller_deduct115", _Path(__file__).resolve().parents[1] / "tools" / "re21_caller_deduct115.py")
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


class DeletedFieldControls(unittest.TestCase):
    def _image(self):
        img = tool.Image.__new__(tool.Image)
        img.data = bytes(24) + b"foo\0" + bytes(0x100)
        img.secs = [{"name": ".dynsym", "offset": 0, "size": 24},
                    {"name": ".dynstr", "offset": 24, "size": 4},
                    {"name": ".text", "address": 0, "offset": 0,
                     "size": 0x100}]
        img.mapped = [(0, 0, 0x100, ".text")]
        img.relative = {}
        img.imports = {0: 0}
        img.text = img.secs[2]
        return _with_section_table(img)
    def test_deleted_image_fields_refused(self):
        self.assertEqual(self._image().import_name(0), "foo")
        self.assertEqual(self._image().section_of(0), (".text", 0))
        self.assertEqual(self._image().read(0, 4), bytes(4))
        self.assertEqual(self._image().word(0), 0)
        self.assertEqual(self._image().code(0, 4), bytes(4))
        for field, call in (("secs", lambda i: i.import_name(0)),
                            ("imports", lambda i: i.import_name(0)),
                            ("data", lambda i: i.import_name(0)),
                            ("mapped", lambda i: i.section_of(0)),
                            ("data", lambda i: i.read(0, 4)),
                            ("mapped", lambda i: i.read(0, 4)),
                            ("relative", lambda i: i.word(0)),
                            ("text", lambda i: i.code(0, 4)),
                            ("data", lambda i: i.code(0, 4))):
            img = self._image()
            delattr(img, field)
            with self.assertRaises(ValueError):
                call(img)

if __name__ == "__main__":
    unittest.main()
