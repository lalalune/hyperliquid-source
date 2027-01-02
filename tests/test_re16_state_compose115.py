import hashlib
import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import re16_state_compose115 as tool  # noqa: E402

PACKET = ROOT / "research" / "work-items" / "RE-016-state-compose-434b9f0-115"


class StateCompose115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = tool.Image(tool.BINARY.read_bytes())
        cls.cases = tool.all_cases()[:450]

    def test_regenerated_evidence_matches_packet(self):
        with tempfile.TemporaryDirectory() as tmp:
            summary = tool.generate(pathlib.Path(tmp))
            self.assertEqual(summary["mismatches"], 0)
            self.assertEqual(summary["cases"], 6000)
            self.assertEqual(summary["body_instructions_executed"], [143, 143])
            self.assertEqual(summary["negative_controls"], {"detected": 24, "total": 24})
            names = sorted(p.name for p in sorted(PACKET.iterdir()) if p.suffix in (".tsv", ".json"))
            self.assertEqual(names, sorted(p.name for p in sorted(pathlib.Path(tmp).iterdir())))
            for name in names:
                self.assertEqual((pathlib.Path(tmp) / name).read_bytes(), (PACKET / name).read_bytes(), name)

    def test_manifest(self):
        rows = (PACKET / "MANIFEST.sha256").read_text().splitlines()
        listed = {}
        for row in rows:
            digest, name = row.split("  ", 1)
            listed[name] = digest
        self.assertEqual(sorted(listed), sorted(p.name for p in sorted(PACKET.iterdir()) if p.name != "MANIFEST.sha256"))
        for name, digest in listed.items():
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_model_matches_machine_code(self):
        _, bad, _ = tool.evaluate(self.image, cases=self.cases)
        self.assertEqual(bad, 0)

    def test_layout_is_a_bijection_onto_input_bytes(self):
        seen_in, seen_out = [], []
        for dst, src, off, n, _, _ in tool.LAYOUT:
            seen_out.extend(range(dst, dst + n))
            if src == "in":
                seen_in.extend(range(off, off + n))
        self.assertEqual(sorted(seen_in), list(range(0xbb4)))
        self.assertEqual(sorted(seen_out), list(range(tool.OUT_SIZE - 4)))

    def test_wrong_models_are_detected(self):
        for name in ("swap_b38_b58", "f32_as_f64", "dealloc_always", "dealloc_never", "block_flag_one"):
            _, bad, _ = tool.evaluate(self.image, mut=frozenset([name]), stop_on_first=True, cases=self.cases)
            self.assertGreater(bad, 0, name)

    def test_corrupted_code_bytes_are_detected(self):
        for va, byte, _ in tool.BYTE_MUTANTS[:6]:
            _, bad, _ = tool.evaluate(self.image, override={va: byte}, stop_on_first=True, cases=self.cases)
            self.assertGreater(bad, 0, hex(va))

    def test_static_pins(self):
        consts, _, pad = tool.static_evidence(self.image)
        self.assertEqual(consts["callers"], {"e8_rel32_sites": ["0x3c2ec16"], "relative_addends": []})
        self.assertEqual(consts["got_slots"]["0x64e9528"]["target"], "0x38c2690")
        self.assertEqual(consts["got_slots"]["0x64df508"]["target"], "import memcpy")
        self.assertEqual(pad, 0x434bcf4)

    def test_wrong_binary_digest_rejected(self):
        data = bytearray(self.image.data)
        data[self.image.text["offset"] + 0x10] ^= 0x40
        with self.assertRaises(tool.ToolError):
            tool.Image(bytes(data))

    def test_address_outside_text_rejected(self):
        with self.assertRaises(tool.ToolError):
            self.image.code(self.image.text["address"] + self.image.text["size"], 4)

    def test_changed_expected_byte_rejected(self):
        class Patched(tool.Image):
            def code(inner, va, size):
                raw = bytearray(super().code(va, size))
                if va <= 0x434bbb6 < va + size:
                    raw[0x434bbb6 - va] = 0x10
                return bytes(raw)
        patched = Patched(self.image.data, check=False)
        with self.assertRaises(tool.ToolError):
            tool.static_evidence(patched)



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
        self.assertEqual(tool.decode(b'\x90', 0)['op'], 0x90)
        self.assertEqual(tool.sym(0), ('abs', 0))
        self.assertEqual(tool.sym(tool.IN_AT), ('in', 0))
        for fn, args in ((tool.decode, (Blob(b'\x90'), 0)),
                         (tool.decode, (b'\x90', Va(0))),
                         (tool.put, (Buf(bytearray(4)), 0, 2, 1)),
                         (tool.put, (bytearray(4), True, 2, 1)),
                         (tool.put, (bytearray(4), 0, Va(2), 1)),
                         (tool.put, (bytearray(4), 0, 2, Va(1))),
                         (tool.u, (Blob(b'\x34\x12'), 0, 2)),
                         (tool.u, (b'\x34\x12', Va(0), 2)),
                         (tool.sym, (True,)),
                         (tool.sym, (Va(0),))):
            with self.assertRaisesRegex(ValueError, 'exact'):
                fn(*args)


import unittest as _ut
import importlib.util as _ilu
from pathlib import Path as _Path
_spec = _ilu.spec_from_file_location("re16_state_compose115", _Path(__file__).resolve().parents[1] / "tools" / "re16_state_compose115.py")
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
