#!/usr/bin/env python3
"""Exercise the committed node #115 .eh_frame CIE census checker.

The checker at tools/foundation_ehframe_cie_census.py reads
artifacts/node/115/hl-node in place and compares its own derived CIE and FDE
census with research/work-items/RE-001-node115-ehframe-cie-census/evidence.json.
This test imports that actual checker and runs it; it does not reimplement the
parse and it never executes or copies the target.
"""
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CHECKER = ROOT / 'tools' / 'foundation_ehframe_cie_census.py'
EVIDENCE = (ROOT / 'research' / 'work-items'
            / 'RE-001-node115-ehframe-cie-census' / 'evidence.json')


def load_checker():
    spec = importlib.util.spec_from_file_location(
        'foundation_ehframe_cie_census_checker', CHECKER)
    if spec is None or spec.loader is None:
        raise AssertionError('cannot load checker %s' % CHECKER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class CensusCheckerTest(unittest.TestCase):
    def setUp(self):
        self.module = load_checker()
        self.assertEqual(self.module.EVIDENCE, EVIDENCE)

    def test_saved_packet_matches_the_pinned_target(self):
        recorded = json.loads(EVIDENCE.read_text(encoding='utf-8'))
        self.assertEqual(recorded['target_sha256'], self.module.TARGET_SHA256)
        self.assertEqual(recorded['target_size'], self.module.TARGET_SIZE)
        self.assertEqual(self.module.main([]), 0)

    def test_tampered_recorded_extent_is_rejected(self):
        recorded = json.loads(EVIDENCE.read_text(encoding='utf-8'))
        recorded['fde_census']['extent_bytes_total'] += 1
        with tempfile.TemporaryDirectory() as directory:
            tampered = Path(directory) / 'evidence.json'
            tampered.write_text(json.dumps(recorded), encoding='utf-8')
            self.module.EVIDENCE = tampered
            try:
                with self.assertRaises(self.module.CheckError):
                    self.module.main([])
            finally:
                self.module.EVIDENCE = EVIDENCE

    def test_authentication_rejects_a_different_target_identity(self):
        with self.assertRaises(self.module.CheckError):
            self.module.authenticate(self.module.TARGET_SIZE, '0' * 64)
        with self.assertRaises(self.module.CheckError):
            self.module.authenticate(self.module.TARGET_SIZE + 1,
                                     self.module.TARGET_SHA256)


if __name__ == '__main__':
    unittest.main()


class DuplicateSectionTest(unittest.TestCase):
    """Synthetic ELF headers: no pinned target needed."""

    def _elf(self, names):
        import struct as _struct
        shstr = b'\x00'
        offsets = []
        for name in names:
            offsets.append(len(shstr))
            shstr += name.encode('ascii') + b'\x00'
        shoff = 64
        shstr_off = shoff + 64 * (len(names) + 1)
        data = bytearray(shstr_off + len(shstr))
        data[0:4] = b'\x7fELF'
        data[4] = 2
        data[5] = 1
        _struct.pack_into('<Q', data, 0x28, shoff)
        _struct.pack_into('<HHH', data, 0x3a, 64, len(names) + 1, len(names))
        for index, name_off in enumerate(offsets):
            _struct.pack_into('<IIQQQQ', data, shoff + 64 * index,
                              name_off, 1, 0, 0x1000 + index, 0, 0)
        _struct.pack_into('<IIQQQQ', data, shoff + 64 * len(names),
                          0, 3, 0, 0, shstr_off, len(shstr))
        data[shstr_off:] = shstr
        return bytes(data)

    def test_unique_section_names_parse(self):
        module = load_checker()
        sections = module.elf_sections(self._elf(['.text', '.eh_frame']))
        self.assertEqual(0x1000, sections['.text']['addr'])
        self.assertEqual(0x1001, sections['.eh_frame']['addr'])

    def test_duplicate_eh_frame_is_refused(self):
        module = load_checker()
        with self.assertRaises(module.CheckError):
            module.elf_sections(self._elf(['.eh_frame', '.eh_frame']))

    def test_duplicate_text_is_refused(self):
        module = load_checker()
        with self.assertRaises(module.CheckError):
            module.elf_sections(self._elf(['.text', '.eh_frame', '.text']))
