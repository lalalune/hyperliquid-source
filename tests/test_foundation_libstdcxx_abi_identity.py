'''Identity-reader controls for tools/foundation_libstdcxx_abi.py.

A synthetic ELF carries .dynsym/.dynstr/.dynamic/.gnu.version/
.gnu.version_r/.text as positive controls; each corrupted spelling of
the same family must be refused instead of attested. Real system
binaries are derived through the same reader when present.
'''
import copy
import importlib.util
import json
import struct
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / 'tools/foundation_libstdcxx_abi.py'
DYNSTR = b'\x00libstdc++.so.6\x00GLIBCXX_3.4\x00_Zfoo\x00'
LIB, VER, SYMNAME = 1, 16, 28


def load_tool():
    spec = importlib.util.spec_from_file_location(
        'foundation_libstdcxx_abi', TOOL)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def build(sections, machine=62, etype=3, ident_version=1,
          shnum_override=None):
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
    ident = b'\x7fELF' + bytes([2, 1, ident_version, 0]) + b'\x00' * 8
    body[:64] = struct.pack(
        '<16sHHIQQQIHHHHHH', ident, etype, machine, 1, 0, 0, shoff, 0,
        64, 0, 0, 64, total if shnum_override is None else shnum_override,
        total - 1)

    def sh(name_o, typ, flags, addr, offset, size, link, info, align,
           entsize):
        return struct.pack('<IIQQQQIIQQ', name_o, typ, flags, addr,
                           offset, size, link, info, align, entsize)

    null = sections[0].get('_null', {}) if sections else {}
    body += sh(0, 0, 0, 0, 0, null.get('size', 0), null.get('link', 0),
               0, 0, 0)
    for index, (section, offset, size) in enumerate(rows):
        body += sh(name_off[index + 1], section.get('type', 1),
                   section.get('flags', 2),
                   section.get('addr', 0x400000 + offset), offset, size,
                   section.get('link', 0), section.get('info', 0),
                   section.get('align', 8), section.get('entsize', 0))
    body += sh(name_off[-1], 3, 0, 0, shstr_off, len(shstr), 0, 0, 1, 0)
    return bytes(body)


def elf_hash(name):
    value = 0
    for byte in name.encode():
        value = (value << 4) + byte
        high = value & 0xF0000000
        if high:
            value ^= high >> 24
        value &= ~high
    return value & 0xFFFFFFFF


def dynamic_blob(needed=(LIB,), verneed=0x400400, strtab=0x400100,
                 tail=()):
    entries = [(1, value) for value in needed]
    entries += [(5, strtab), (10, len(DYNSTR)), (6, 0x400000), (11, 24),
                (0x6FFFFFF0, 0x400300), (0x6FFFFFFE, verneed),
                (0x6FFFFFFF, 1), (0, 0)]
    entries += list(tail)
    return b''.join(struct.pack('<qQ', tag, value)
                    for tag, value in entries)


def verneed_blob(revision=1, flags=0, other=2, hash_value=None,
                 next_offset=0, aux_offset=16, aux_next=0, file_off=LIB):
    return (struct.pack('<HHIII', revision, 1, file_off, aux_offset,
                        next_offset)
            + b'\x00' * max(0, aux_offset - 16)
            + struct.pack('<IHHII',
                          elf_hash('GLIBCXX_3.4')
                          if hash_value is None else hash_value,
                          flags, other, VER, aux_next))


def base_sections(**overrides):
    symbols = (b'\x00' * 24
               + struct.pack('<IBBHQQ', SYMNAME, 0x12, 0, 6, 0x401000, 4)
               + struct.pack('<IBBHQQ', SYMNAME, 0x12, 0, 0, 0, 0))
    sections = [
        {'name': '.dynsym', 'type': 11, 'flags': 2, 'addr': 0x400000,
         'content': symbols, 'entsize': 24, 'link': 2, 'info': 1},
        {'name': '.dynstr', 'type': 3, 'flags': 2, 'addr': 0x400100,
         'content': DYNSTR, 'align': 1},
        {'name': '.dynamic', 'type': 6, 'flags': 3, 'addr': 0x400200,
         'content': dynamic_blob(), 'entsize': 16, 'link': 2},
        {'name': '.gnu.version', 'type': 0x6FFFFFFF, 'flags': 2,
         'addr': 0x400300, 'content': struct.pack('<HHH', 0, 2, 2),
         'entsize': 2, 'link': 1, 'align': 2},
        {'name': '.gnu.version_r', 'type': 0x6FFFFFFE, 'flags': 2,
         'addr': 0x400400, 'content': verneed_blob(), 'link': 2,
         'info': 1},
        {'name': '.text', 'type': 1, 'flags': 6, 'addr': 0x401000,
         'content': b'\x90\xc3', 'align': 16},
    ]
    for key, value in overrides.items():
        index, field = key.rsplit('_', 1)
        sections[int(index)][field] = value
    return sections


class LibstdcxxAbiIdentityTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tool = load_tool()

    def test_synthetic_record_is_exact(self):
        derived = self.tool.derive(build(base_sections()))
        self.assertEqual(['libstdc++.so.6'], derived['needed'])
        self.assertEqual(
            [{'file': 'libstdc++.so.6', 'revision': 1,
              'entries': [{'index': 2, 'name': 'GLIBCXX_3.4'}]}],
            derived['version_need']['records'])
        self.assertEqual(
            {'symbols': 3, 'version_indices': 3, 'version_carriers': 2,
             'defined_nonempty_versioned': 1}, derived['dynsym'])
        # Extended numbering is the one valid large-table spelling.
        extended = base_sections()
        extended[0]['_null'] = {'size': 8}
        self.assertEqual(
            derived['needed'],
            self.tool.derive(build(extended, shnum_override=0))['needed'])

    def test_section_identity_family_is_refused(self):
        cases = [
            build(base_sections(**{'0_type': 1})),
            build(base_sections(**{'0_flags': 0})),
            build(base_sections(**{'0_entsize': 0})),
            build(base_sections(**{'0_link': 6})),
            build(base_sections(**{'1_type': 1})),
            build(base_sections(**{'2_entsize': 0})),
            build(base_sections(**{'2_flags': 2})),
            build(base_sections(**{'3_entsize': 0})),
            build(base_sections(**{'3_link': 2})),
            build(base_sections(**{'4_type': 1})),
            build(base_sections(**{'4_info': 9})),
            build(base_sections(**{'5_type': 8})),
            build(base_sections(**{'5_flags': 2})),
            build(base_sections(), machine=183),
            build(base_sections(), etype=1),
            build(base_sections(), ident_version=9),
        ]
        for blob in cases:
            with self.assertRaises(self.tool.DerivationError):
                self.tool.derive(blob)

    def test_dynamic_identity_family_is_refused(self):
        variants = [
            dynamic_blob(tail=[(1, LIB)]),
            dynamic_blob(needed=(LIB, LIB)),
            dynamic_blob(needed=(0,)),
            dynamic_blob(strtab=0x400999),
            dynamic_blob(verneed=0x400410),
        ]
        for blob in variants:
            with self.assertRaises(self.tool.DerivationError):
                self.tool.derive(build(base_sections(**{'2_content': blob})))

    def test_version_need_identity_family_is_refused(self):
        variants = [
            verneed_blob(revision=9),
            verneed_blob(other=0x8002),
            verneed_blob(hash_value=123),
            verneed_blob(flags=9),
            verneed_blob(next_offset=32),
            verneed_blob(aux_offset=32),
            verneed_blob(aux_next=16),
            verneed_blob(file_off=0),
        ]
        for blob in variants:
            with self.assertRaises(self.tool.DerivationError):
                self.tool.derive(build(base_sections(**{'4_content': blob})))

    def test_symbol_and_packet_spellings_are_exact(self):
        bad_name = (b'\x00' * 24
                    + struct.pack('<IBBHQQ', 9999, 0x12, 0, 6, 0x401000, 4)
                    + struct.pack('<IBBHQQ', SYMNAME, 0x12, 0, 0, 0, 0))
        nonzero_zero = b'\x01' + build(base_sections())[65:65] + (
            b'\x00' * 23
            + struct.pack('<IBBHQQ', SYMNAME, 0x12, 0, 6, 0x401000, 4)
            + struct.pack('<IBBHQQ', SYMNAME, 0x12, 0, 0, 0, 0))
        for symbols in (bad_name, nonzero_zero):
            with self.assertRaises(self.tool.DerivationError):
                self.tool.derive(
                    build(base_sections(**{'0_content': symbols})))
        with self.assertRaises(self.tool.DerivationError):
            self.tool.derive(bytearray(build(base_sections())))
        derived = self.tool.derive(build(base_sections()))
        recorded = copy.deepcopy(derived)
        recorded['dynsym']['symbols'] = 3.0
        recorded['version_need']['num'] = True
        with tempfile.TemporaryDirectory() as directory:
            packet = Path(directory)
            (packet / 'evidence.json').write_text(
                json.dumps({'derived': recorded}, sort_keys=True))
            with self.assertRaises(self.tool.DerivationError):
                self.tool.compare_packet(directory, derived)
            (packet / 'evidence.json').write_text(
                '{"derived": {"needed": ["x"]}, "derived": '
                + json.dumps(derived, sort_keys=True) + '}')
            with self.assertRaises(self.tool.DerivationError):
                self.tool.compare_packet(directory, derived)
            (packet / 'evidence.json').write_text('{"derived": NaN}')
            with self.assertRaises(self.tool.DerivationError):
                self.tool.compare_packet(directory, derived)
            (packet / 'evidence.json').write_text(
                json.dumps({'derived': derived}, sort_keys=True))
            self.assertTrue(self.tool.compare_packet(directory, derived))

    def test_real_binary_controls(self):
        for path in ('/bin/ls', '/usr/bin/python3.12'):
            try:
                data = Path(path).read_bytes()
            except OSError:
                continue
            derived = self.tool.derive(data)
            self.assertTrue(derived['needed'])
            self.assertEqual(derived['dynsym']['symbols'],
                             derived['dynsym']['version_indices'])
            self.assertGreater(derived['dynsym']['version_carriers'], 0)
            self.assertEqual(
                derived['version_need']['num'],
                len(derived['version_need']['records']))


if __name__ == '__main__':
    unittest.main()
