'''Identity-reader controls for tools/foundation_literal_inventory.py.

A synthetic ELF carries the scan sections, a dynamic symbol table and a
.rela.dyn family as positive controls; each corrupted spelling of the
same family must be refused instead of attested. Real system binaries
are parsed through the same reader when present.
'''
import copy
import hashlib
import importlib.util
import io
import struct
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / 'tools/foundation_literal_inventory.py'


def load_tool():
    spec = importlib.util.spec_from_file_location(
        'foundation_literal_inventory', TOOL)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def build(sections, machine=62, etype=3, shentsize=64, shnum_override=None,
          shstrndx_override=None):
    names = [b''] + [s['name'].encode() for s in sections] + [b'.shstrtab']
    shstr = b''
    name_off = []
    for name in names:
        name_off.append(len(shstr))
        shstr += name + b'\x00'
    body = bytearray(b'\x00' * 64)
    rows = []
    for section in sections:
        content = section.get('content', b'')
        size = section.get('size', len(content))
        if 'offset' in section:
            offset = section['offset']
        else:
            while len(body) % 8:
                body.append(0)
            offset = len(body)
            body += content
            if len(content) < size and section.get('type') != 8:
                body += b'\x00' * (size - len(content))
        rows.append((section, offset, size))
    while len(body) % 8:
        body.append(0)
    shstr_off = len(body)
    body += shstr
    while len(body) % 8:
        body.append(0)
    shoff = len(body)
    total = len(sections) + 2
    ident = b'\x7fELF' + bytes([2, 1, 1, 0]) + b'\x00' * 8
    body[:64] = struct.pack(
        '<16sHHIQQQIHHHHHH', ident, etype, machine, 1, 0, 0, shoff, 0,
        64, 0, 0, shentsize,
        total if shnum_override is None else shnum_override,
        total - 1 if shstrndx_override is None else shstrndx_override)

    def sh(name_o, typ, flags, addr, offset, size, link, info, align, entsize):
        return struct.pack('<IIQQQQIIQQ', name_o, typ, flags, addr, offset,
                           size, link, info, align, entsize)

    null = sections[0].get('_null', {}) if sections else {}
    body += sh(0, 0, 0, 0, 0, null.get('size', 0), null.get('link', 0), 0, 0, 0)
    for index, (section, offset, size) in enumerate(rows):
        body += sh(name_off[index + 1], section.get('type', 1),
                   section.get('flags', 2),
                   section.get('addr', 0x400000 + offset), offset, size,
                   section.get('link', 0), section.get('info', 0),
                   section.get('align', 8), section.get('entsize', 0))
    body += sh(name_off[-1], 3, 0, 0, shstr_off, len(shstr), 0, 0, 1, 0)
    return bytes(body)


def rela(*records):
    return b''.join(struct.pack('<QQq', slot, info, addend)
                    for slot, info, addend in records)


def base_sections(rela_blob=None, **overrides):
    if rela_blob is None:
        # One RELATIVE slot targets the first printed literal VA.
        rela_blob = rela((0x404000, 8, 0x400003), (0x404008, 8, 0x400020),
                         (0x404010, (5 << 32) | 1, 0))
    sections = [
        {'name': '.rodata', 'type': 1, 'flags': 2, 'addr': 0x400000,
         'content': b'xx hl-node yy hl-node zz'},
        {'name': '.data.rel.ro', 'type': 1, 'flags': 3, 'addr': 0x403000,
         'content': b'hl-node!'},
        {'name': '.data', 'type': 1, 'flags': 3, 'addr': 0x404100,
         'content': b'12345678'},
        {'name': '.dynsym', 'type': 11, 'flags': 2, 'addr': 0x401000,
         'content': b'\x00' * 24, 'entsize': 24, 'link': 6, 'info': 1},
        {'name': '.rela.dyn', 'type': 4, 'flags': 2, 'addr': 0x402000,
         'content': rela_blob, 'entsize': 24, 'link': 4},
    ]
    for key, value in overrides.items():
        index, field = key.rsplit('_', 1)
        sections[int(index)][field] = value
    return sections


class LiteralInventoryIdentityTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tool = load_tool()

    def derive_on(self, blob):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / 'hl-node'
            target.write_bytes(blob)
            self.tool.TARGET = target
            self.tool.EXPECTED_SHA256 = hashlib.sha256(blob).hexdigest()
            return self.tool.derive()

    def test_synthetic_inventory_is_exact(self):
        derived = self.derive_on(build(base_sections()))
        self.assertEqual(3, derived['literal']['occurrences'])
        self.assertEqual({'entries': 3, 'relative_relocations': 2},
                         derived['rela_dyn'])
        printed = derived['literal']['printed_occurrences']
        self.assertEqual(['0x400003', '0x40000e', '0x403000'],
                         [record['va'] for record in printed])
        self.assertEqual([1, 0, 0],
                         [record['relative_slots'] for record in printed])
        self.assertEqual([], self.tool.compare(copy.deepcopy(derived), derived))
        self.assertEqual(9, self.tool.run_controls(derived))

    def test_section_identity_family_is_refused(self):
        duplicate = base_sections()
        duplicate.insert(0, {'name': '.rodata', 'type': 1, 'flags': 2,
                             'addr': 0x3ff000, 'content': b'decoy only'})
        nobits = base_sections()
        nobits[2] = {'name': '.data', 'type': 8, 'flags': 3,
                     'addr': 0x404100, 'size': 24, 'offset': 64}
        cases = [
            build(duplicate),
            build(base_sections(**{'0_flags': 0})),
            build(nobits),
            build(base_sections(), machine=183),
            build(base_sections(), etype=1),
            build(base_sections(), shentsize=65),
            build(base_sections(), shstrndx_override=99),
        ]
        for blob in cases:
            with self.assertRaises(ValueError):
                self.derive_on(blob)
        # Extended numbering is the one valid spelling of a large table.
        extended = base_sections()
        extended[0]['_null'] = {'size': 7}
        sections = self.tool.parse_sections(
            io.BytesIO(build(extended, shnum_override=0)))
        self.assertIn('.rela.dyn', sections)

    def test_rela_identity_family_is_refused(self):
        variants = [
            rela((0x404000, 8, 0x400003)) + b'\x01\x02\x03',
            rela((0x404000, (7 << 32) | 8, 0x400003)),
            rela((0x404000, 8, -5)),
            rela((0x404000, 8, 0x400003), (0x404000, 8, 0x400020)),
            rela((0x404003, 8, 0x400003)),
        ]
        for blob in variants:
            with self.assertRaises(ValueError):
                self.derive_on(build(base_sections(rela_blob=blob)))
        for overrides in ({'4_entsize': 0}, {'4_flags': 0}, {'4_link': 1}):
            with self.assertRaises(ValueError):
                self.derive_on(build(base_sections(**overrides)))
        missing = [s for s in base_sections() if s['name'] != '.rela.dyn']
        with self.assertRaises(ValueError):
            self.derive_on(build(missing))

    def test_entry_point_spellings_are_exact(self):
        for offset, size in ((True, 2), (0.0, 2), (0, -1), (0, 2.0)):
            with self.assertRaises(ValueError):
                self.tool.read_at(io.BytesIO(b'abcdef'), offset, size)
        self.assertEqual(b'bc', self.tool.read_at(io.BytesIO(b'abcdef'), 1, 2))
        with self.assertRaises(ValueError):
            self.tool.sha256_file(123)

    def test_evidence_spellings_are_exact(self):
        derived = self.derive_on(build(base_sections()))
        recorded = copy.deepcopy(derived)
        recorded['literal']['occurrences'] = float(
            derived['literal']['occurrences'])
        recorded['literal']['printed_occurrences'][1]['relative_slots'] = False
        self.assertIn('literal record', self.tool.compare(recorded, derived))
        with tempfile.TemporaryDirectory() as directory:
            evidence = Path(directory) / 'evidence.json'
            self.tool.EVIDENCE = evidence
            for text in ('{"a": 1, "a": 2}', '{"a": NaN}', '[1, 2]'):
                evidence.write_text(text, encoding='utf-8')
                with self.assertRaises(ValueError):
                    self.tool.load_evidence()

    def test_real_binary_controls(self):
        for path in ('/bin/ls', '/usr/bin/python3.12'):
            try:
                handle = open(path, 'rb')
            except OSError:
                continue
            with handle:
                sections = self.tool.parse_sections(handle)
                entries, counts = self.tool._rela_counts(handle, sections)
            self.assertEqual(sections['.rela.dyn']['size'] // 24, entries)
            self.assertGreater(entries, 0)
            self.assertLessEqual(sum(counts.values()), entries)


if __name__ == '__main__':
    unittest.main()
