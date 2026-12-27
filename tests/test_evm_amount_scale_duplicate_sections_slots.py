"""Duplicate section / relocation-slot controls for tools/evm_amount_scale.py.

sections() silently let a second section header with the same name
overwrite the first, and Image.slots() silently let a second
RELATIVE (or stub GLOB_DAT) relocation overwrite an earlier slot,
while relative_relocs() already refuses duplicate RELATIVE slots.
A crafted image could therefore redirect .text/.rela.dyn parsing or
a GOT slot to attacker-chosen bytes/addends without any refusal.

Importing the verifier is avoided: the test extracts sections(),
_require_fields() and Image via AST.
"""
import ast
import struct
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_image():
    source = (ROOT / 'tools' / 'evm_amount_scale.py').read_text(encoding='utf-8')
    tree = ast.parse(source)
    body = [node for node in tree.body
            if (isinstance(node, ast.FunctionDef)
                and node.name in ('sections', '_require_fields'))
            or (isinstance(node, ast.ClassDef) and node.name == 'Image')]

    class EvidenceError(Exception):
        pass

    namespace = {'struct': struct, 'EvidenceError': EvidenceError,
                 'MASK': (1 << 64) - 1,
                 'MEMSET_STUB': 0x7fff0010, 'MEMCPY_STUB': 0x7fff0020,
                 '_MISSING': object()}
    exec(compile(ast.Module(body=body, type_ignores=[]),
                 'evm_amount_scale.py', 'exec'), namespace)
    return namespace['sections'], namespace['Image'], EvidenceError


def synthetic_elf(entries):
    """entries: list of (name, typ, addr, blob). A null section and
    .shstrtab are added automatically."""
    names = [b''] + [name.encode() for name, *_ in entries] + [b'.shstrtab']
    shstr = b'\0'.join(names) + b'\0'
    offsets, pos = {}, 1
    for name in names[1:]:
        offsets[name] = pos
        pos += len(name) + 1
    body = bytearray()
    laid = []
    for name, typ, addr, blob in entries:
        laid.append((offsets[name.encode()], typ, addr, 64 + len(body), len(blob)))
        body += blob
    shstr_off = 64 + len(body)
    shoff = shstr_off + len(shstr)
    hdr = bytearray(64)
    hdr[:6] = b'\x7fELF\x02\x01'
    hdr[6] = 1
    struct.pack_into('<Q', hdr, 0x28, shoff)
    struct.pack_into('<HHH', hdr, 0x3a, 64, len(entries) + 2, len(entries) + 1)
    headers = [bytes(64)]
    for name_off, typ, addr, off, size in laid:
        headers.append(struct.pack('<IIQQQQIIQQ', name_off, typ, 0, addr,
                                   off, size, 0, 0, 1, 0))
    headers.append(struct.pack('<IIQQQQIIQQ', offsets[b'.shstrtab'], 3, 0, 0,
                               shstr_off, len(shstr), 0, 0, 1, 0))
    return bytes(hdr) + bytes(body) + shstr + b''.join(headers)


class DuplicateSectionsSlotsTests(unittest.TestCase):
    def test_duplicate_section_name_refused(self):
        sections, _, EvidenceError = load_image()
        data = synthetic_elf([
            ('.text', 1, 0x1000, b'\x90' * 16),
            ('.text', 1, 0x2000, b'\xcc' * 16),
        ])
        with self.assertRaisesRegex(EvidenceError, 'duplicate section'):
            sections(data)

    def test_distinct_sections_still_parse(self):
        sections, _, _ = load_image()
        data = synthetic_elf([
            ('.text', 1, 0x1000, b'\x90' * 16),
            ('.rodata', 1, 0x2000, b'\x00' * 16),
        ])
        self.assertEqual(sections(data)['.text'][0], 0x1000)
        self.assertEqual(sections(data)['.rodata'][0], 0x2000)

    def _slots_image(self, relocs):
        _, Image, EvidenceError = load_image()
        rela = b''.join(struct.pack('<QQq', where, info, addend)
                        for where, info, addend in relocs)
        dynstr = b'\0memset\0'
        dynsym = bytes(24) + struct.pack('<IBBHQQ', 1, 0, 0, 0, 0, 0)
        data = synthetic_elf([
            ('.rela.dyn', 4, 0, rela),
            ('.dynsym', 11, 0, dynsym),
            ('.dynstr', 3, 0, dynstr),
            ('.got', 1, 0x4000, bytes(0x40)),
        ])
        return Image, EvidenceError, data

    def test_duplicate_relative_slot_refused(self):
        Image, EvidenceError, data = self._slots_image([
            (0x4000, 8, 0x1111),
            (0x4000, 8, 0x2222),
        ])
        with self.assertRaisesRegex(EvidenceError, 'duplicate relocation slot'):
            Image(data).slots()

    def test_relative_then_stub_glob_dat_slot_refused(self):
        Image, EvidenceError, data = self._slots_image([
            (0x4000, 8, 0x1111),
            (0x4000, (1 << 32) | 6, 0),
        ])
        with self.assertRaisesRegex(EvidenceError, 'duplicate relocation slot'):
            Image(data).slots()

    def test_distinct_slots_still_parse(self):
        Image, _, data = self._slots_image([
            (0x4000, 8, 0x1111),
            (0x4008, (1 << 32) | 6, 0),
        ])
        self.assertEqual(Image(data).slots(),
                         {0x4000: 0x1111, 0x4008: 0x7fff0010})


if __name__ == '__main__':
    unittest.main()
