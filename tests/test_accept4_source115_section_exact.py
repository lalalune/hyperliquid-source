"""Fail-closed controls for accept4_source115 section lookups.

Image built its section map last-wins, so a duplicated
.text/.rela.dyn/.dynsym/.dynstr silently decided which table the
accept4 proof reads (while inspect() re-read .rela.dyn first-match, so
the import-writer census and the relative/named maps could come from
different tables); section types were never checked, so a non-SHT_RELA
.rela.dyn or non-SHT_DYNSYM .dynsym was parsed as records; duplicate
RELATIVE r_offset records collapsed last-wins; a dynamic symbol name
offset was not bounded to .dynstr, so the name could be read from
unrelated file bytes past the section; and frame_bytes() took the
first .eh_frame, raising StopIteration when absent.
"""
import struct
import sys
import types
import unittest
from pathlib import Path

# accept4_source115 imports capstone at module level; these controls
# exercise only the ELF section/relocation parsing, never decoding.
if 'capstone' not in sys.modules:
    stub = types.ModuleType('capstone')
    stub.Cs = object
    stub.CS_ARCH_X86 = 3
    stub.CS_MODE_64 = 8
    sys.modules['capstone'] = stub

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import accept4_source115 as subject


def elf(sections):
    """Minimal ELF64-LE image: [(name, type, payload)] plus .eh_frame/.shstrtab."""
    sections = list(sections)
    if not any(name == '.eh_frame' for name, _t, _p in sections):
        sections += [('.eh_frame', 1, b'\0' * 4)]
    names = b'\0'
    offsets = {}
    for name, _typ, _payload in sections:
        if name not in offsets:
            offsets[name] = len(names)
            names += name.encode() + b'\0'
    shstr_name = len(names)
    names += b'.shstrtab\0'
    body = bytearray(b'\x7fELF\x02\x01' + b'\0' * 58)
    rows = [(0, 0, 0, 0, 0)]
    for name, typ, payload in sections:
        off = len(body)
        body += payload
        rows.append((offsets[name], typ, 0x1000 + off, off, len(payload)))
    shstr_off = len(body)
    body += names
    rows.append((shstr_name, 3, 0, shstr_off, len(names)))
    shoff = len(body)
    for name_off, typ, addr, off, size in rows:
        body += struct.pack('<IIQQQQIIQQ', name_off, typ, 0, addr, off,
                            size, 0, 0, 1, 0)
    struct.pack_into('<Q', body, 40, shoff)
    struct.pack_into('<HHH', body, 58, 64, len(rows), len(rows) - 1)
    return bytes(body)


def rela(*entries):
    return b''.join(struct.pack('<QQq', off, info, addend)
                    for off, info, addend in entries)


def dynsym(*name_offsets):
    return b''.join(struct.pack('<IBBHQQ', off, 0, 0, 0, 0, 0)
                    for off in name_offsets)


def base_sections(**overrides):
    sections = {
        '.text': ('.text', 1, b'\x90\xc3'),
        '.rela.dyn': ('.rela.dyn', 4, rela((0x2000, 8, 0x3000),
                                           (0x2008, (1 << 32) | 6, 0))),
        '.dynsym': ('.dynsym', 11, dynsym(0, 1)),
        '.dynstr': ('.dynstr', 3, b'\0accept4\0'),
    }
    sections.update(overrides)
    return [s for s in sections.values() if s is not None]


class Accept4SectionExactTest(unittest.TestCase):
    def image(self, sections):
        return subject.Image(elf(sections))

    def test_valid_sections_are_read(self):
        image = self.image(base_sections())
        self.assertEqual(image.text_bytes()[1], b'\x90\xc3')
        self.assertEqual(image.relative, {0x2000: 0x3000})
        self.assertEqual(image.named, {'accept4': [0x2008]})

    def test_duplicate_text_is_refused(self):
        with self.assertRaises(subject.EvidenceError):
            self.image(base_sections() + [('.text', 1, b'\xc3')])

    def test_duplicate_rela_is_refused(self):
        with self.assertRaises(subject.EvidenceError):
            self.image(base_sections() +
                       [('.rela.dyn', 4, rela((0x2000, 8, 2)))])

    def test_duplicate_dynsym_is_refused(self):
        with self.assertRaises(subject.EvidenceError):
            self.image(base_sections() + [('.dynsym', 11, dynsym(0, 1))])

    def test_duplicate_dynstr_is_refused(self):
        with self.assertRaises(subject.EvidenceError):
            self.image(base_sections() + [('.dynstr', 3, b'\0close\0')])

    def test_non_rela_rela_dyn_is_refused(self):
        with self.assertRaises(subject.EvidenceError):
            self.image(base_sections(
                **{'.rela.dyn': ('.rela.dyn', 1, rela((0x2000, 8, 1)))}))

    def test_non_dynsym_dynsym_is_refused(self):
        with self.assertRaises(subject.EvidenceError):
            self.image(base_sections(
                **{'.dynsym': ('.dynsym', 1, dynsym(0, 1))}))

    def test_non_strtab_dynstr_is_refused(self):
        with self.assertRaises(subject.EvidenceError):
            self.image(base_sections(
                **{'.dynstr': ('.dynstr', 1, b'\0accept4\0')}))

    def test_duplicate_relative_slot_is_refused(self):
        with self.assertRaises(subject.EvidenceError):
            self.image(base_sections(
                **{'.rela.dyn': ('.rela.dyn', 4,
                                 rela((0x2000, 8, 1), (0x2000, 8, 2)))}))

    def test_symbol_name_outside_dynstr_is_refused(self):
        # st_name points past .dynstr into later file bytes; the name
        # must not be read from outside the string table.
        with self.assertRaises(subject.EvidenceError):
            self.image(base_sections(
                **{'.dynsym': ('.dynsym', 11, dynsym(0, 4096))}))

if __name__ == '__main__':
    unittest.main()
