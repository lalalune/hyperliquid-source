import hashlib
import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import re16_state_materialize115 as tool  # noqa: E402

PACKET = ROOT / "research" / "work-items" / "RE-016-state-materialize-3c2e860-115"


class StateMaterialize115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = tool.Image(tool.BINARY.read_bytes())
        cls.consts, _, cls.pad, cls.drops = tool.static_evidence(cls.image)
        cls.cases = tool.all_cases()[:450]

    def test_regenerated_evidence_matches_packet(self):
        with tempfile.TemporaryDirectory() as tmp:
            summary = tool.generate(pathlib.Path(tmp))
            self.assertEqual(summary["mismatches"], 0)
            self.assertEqual(summary["cases"], 6000)
            self.assertEqual(summary["body_instructions_executed"], [422, 422])
            self.assertEqual(summary["negative_controls"], {"detected": 20, "total": 20})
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
        _, bad, _ = tool.evaluate(self.image, self.drops, cases=self.cases)
        self.assertEqual(bad, 0)

    def test_layout_covers_output_once_and_input_outside_sub_value(self):
        seen_in, seen_out = [], []
        for dst, src, off, n, _ in tool.LAYOUT:
            seen_out.extend(range(dst, dst + n))
            if src == "in":
                seen_in.extend(range(off, off + n))
        self.assertEqual(sorted(seen_out), list(range(0x42c5)))
        self.assertEqual(sorted(seen_in), list(range(tool.SUB_AT)) + list(range(tool.SUB_AT + tool.SUB_SIZE, 0x27a5)))
        self.assertEqual(tool.OUT_SIZE - tool.IN_SIZE, tool.BLOCK)
        self.assertEqual(tool.COMPOSED, tool.SUB_SIZE + tool.BLOCK)

    def test_wrong_models_are_detected(self):
        for name in tool.MODEL_MUTANTS:
            _, bad, _ = tool.evaluate(self.image, self.drops, mut=frozenset([name]), stop_on_first=True,
                                      cases=self.cases)
            self.assertGreater(bad, 0, name)

    def test_corrupted_code_bytes_are_detected(self):
        for va, byte, _ in tool.BYTE_MUTANTS[:5]:
            _, bad, _ = tool.evaluate(self.image, self.drops, override={va: byte}, stop_on_first=True,
                                      cases=self.cases)
            self.assertGreater(bad, 0, hex(va))

    def test_static_pins(self):
        self.assertEqual(self.consts["callers"]["e8_rel32_sites"], [])
        self.assertEqual(self.consts["callers"]["relative_addends"], ["0x64e9630"])
        self.assertEqual(self.consts["callers"]["slot_call_sites_in_boundary"], ["0x3c13665"])
        self.assertEqual(self.consts["callers"]["composer_e8_rel32_sites"], ["0x3c2ec16"])
        self.assertEqual(self.pad, 0x3c2f2d5)
        normal = [r["role"] for r in self.consts["calls"] if not r["in_landing_pad"]]
        self.assertEqual(normal.count("composer"), 1)
        self.assertEqual(len(normal), 17)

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
                if va <= 0x3c2f1bc < va + size:
                    raw[0x3c2f1bc - va] = 0xd0
                return bytes(raw)
        patched = Patched(self.image.data, check=False)
        with self.assertRaises(tool.ToolError):
            tool.static_evidence(patched)



class ExactTypeControls(unittest.TestCase):
    def test_exact_helpers(self):
        class Va(int):
            pass
        class Buf(bytearray):
            pass
        class Blob(bytes):
            pass
        class Map(dict):
            pass
        class Mut(frozenset):
            pass
        buf = bytearray(4)
        tool.put(buf, 0, 2, 0x1234)
        self.assertEqual(bytes(buf), b"\x34\x12\x00\x00")
        self.assertEqual(tool.u(b"\x34\x12", 0, 2), 0x1234)
        self.assertEqual(tool.sym(tool.IN_AT), ("in", 0))
        self.assertEqual(tool.sym(0), ("abs", 0))
        for fn, args in ((tool.put, (Buf(bytearray(4)), 0, 2, 1)),
                         (tool.put, ([0, 0], 0, 1, 1)),
                         (tool.put, (bytearray(4), True, 1, 1)),
                         (tool.put, (bytearray(4), 0, 2, Va(1))),
                         (tool.u, (Blob(b"\x34\x12"), 0, 2)),
                         (tool.u, ([0x34, 0x12], 0, 1)),
                         (tool.u, (b"\x34\x12", True, 1)),
                         (tool.sym, (True,)),
                         (tool.sym, (Va(0),)),
                         (lambda: tool.model(Map()), ()),
                         (lambda: tool.model({}, Mut()), ())):
            with self.assertRaisesRegex(ValueError, "exact"):
                fn(*args)


import unittest as _ut
import importlib.util as _ilu
from pathlib import Path as _Path
_spec = _ilu.spec_from_file_location("re16_state_materialize115", _Path(__file__).resolve().parents[1] / "tools" / "re16_state_materialize115.py")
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
