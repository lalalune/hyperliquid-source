'''Run the node #115 RE-015 literal inventory checker against saved evidence.'''
import copy
import importlib.util
import io
import struct
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / 'tools/foundation_literal_inventory.py'
PACKET = ROOT / 'research/work-items/RE-015-node115-literal-inventory'


def load_tool():
    spec = importlib.util.spec_from_file_location('foundation_literal_inventory', TOOL)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class LiteralInventoryTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tool = load_tool()
        cls.derived = cls.tool.derive()

    def test_evidence_matches_pinned_bytes(self):
        recorded = self.tool.load_evidence()
        self.assertEqual([], self.tool.compare(recorded, self.derived))

    def test_literal_identity_and_count(self):
        literal = self.derived['literal']
        self.assertEqual('hl-node', literal['token'])
        self.assertEqual('686c2d6e6f6465', literal['token_hex'])
        self.assertEqual(7, literal['length'])
        self.assertEqual(5, literal['occurrences'])

    def test_printed_occurrences_are_rodata_without_relative_slot(self):
        printed = self.derived['literal']['printed_occurrences']
        self.assertEqual(3, len(printed))
        for record in printed:
            self.assertEqual('.rodata', record['section'])
            self.assertEqual('686c2d6e6f6465', record['bytes_hex'])
            self.assertEqual(0, record['relative_slots'])

    def test_packet_files_exist(self):
        for name in ('README.md', 'evidence.json', 'frames.txt',
                     'rodata-window.txt', 'section-table.txt'):
            self.assertTrue((PACKET / name).is_file(), name)

    def test_corruption_controls_are_rejected(self):
        self.assertGreaterEqual(self.tool.run_controls(self.derived), 9)

    def test_unrecorded_top_level_field_is_rejected(self):
        recorded = copy.deepcopy(self.derived)
        recorded['unverified_claim'] = 'not derived from pinned bytes'
        self.assertIn('evidence fields', self.tool.compare(recorded, self.derived))
        self.assertEqual(['evidence record'], self.tool.compare([], self.derived))


class DuplicateSectionTest(unittest.TestCase):
    """Synthetic section tables only; no pinned target needed."""

    def make_elf(self, pairs):
        names = [name for name, _addr in pairs] + ['.shstrtab']
        shstr = b'\x00'
        offsets = {}
        for name in names:
            if name not in offsets:
                offsets[name] = len(shstr)
                shstr += name.encode() + b'\x00'
        shstr_off = 64
        shoff = shstr_off + len(shstr)
        sections = ([(0, 0, 0, 0, 0)]
                    + [(offsets[name], 1, addr, 0, 16) for name, addr in pairs]
                    + [(offsets['.shstrtab'], 3, 0, shstr_off, len(shstr))])
        header = bytearray(64)
        header[:4] = b'\x7fELF'
        header[4] = 2
        header[5] = 1
        struct.pack_into('<Q', header, 0x28, shoff)
        struct.pack_into('<HHH', header, 0x3a, 64, len(sections),
                         len(sections) - 1)
        table = b''.join(
            struct.pack('<IIQQQQIIQQ', name_off, stype, 0, addr, offset,
                        size, 0, 0, 1, 0)
            for name_off, stype, addr, offset, size in sections)
        return io.BytesIO(bytes(header) + shstr + table)

    def setUp(self):
        self.tool = load_tool()

    def test_unique_section_names_still_parse(self):
        sections = self.tool.parse_sections(
            self.make_elf([('.rodata', 0x1000), ('.data', 0x2000)]))
        self.assertEqual(sections['.rodata']['addr'], 0x1000)
        self.assertEqual(sections['.data']['addr'], 0x2000)

    def test_duplicate_scan_section_is_refused(self):
        with self.assertRaises(AssertionError):
            self.tool.parse_sections(
                self.make_elf([('.rodata', 0x1000), ('.rodata', 0x9000)]))

    def test_duplicate_rela_dyn_is_refused(self):
        with self.assertRaises(AssertionError):
            self.tool.parse_sections(
                self.make_elf([('.rela.dyn', 0x1000), ('.rela.dyn', 0x9000)]))

    def test_duplicate_unnamed_sections_are_tolerated(self):
        sections = self.tool.parse_sections(
            self.make_elf([('', 0), ('', 0), ('.rodata', 0x1000)]))
        self.assertEqual(sections['.rodata']['addr'], 0x1000)


if __name__ == '__main__':
    unittest.main()
