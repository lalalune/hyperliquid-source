"""load_coverage counts only allocated sections as coverage.

A non-allocated executable section named .text (a debug/note alias)
used to supply the .text denominator and host code windows, and a
non-allocated section named like a data section used to host data
windows, although neither is loaded. The section table is stubbed;
registry, manifest and evidence files are staged for real.
"""
import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


TARGET = bytes(range(64))
CODE = TARGET[:16]
DATA = TARGET[32:48]


def sections(text_flags, data_flags):
    return [
        {'name': '.text', 'type': 1, 'flags': text_flags,
         'address': 0x1000, 'offset': 0, 'size': 16},
        {'name': '.rodata', 'type': 1, 'flags': data_flags,
         'address': 0x3000, 'offset': 32, 'size': 16},
        {'name': '.rela.dyn', 'type': 4, 'flags': 2,
         'address': 0x2000, 'offset': 16, 'size': 0},
        {'name': '.dynsym', 'type': 11, 'flags': 2,
         'address': 0x2100, 'offset': 16, 'size': 0},
        {'name': '.dynstr', 'type': 3, 'flags': 2,
         'address': 0x2200, 'offset': 16, 'size': 1},
    ]


class AllocatedSectionTests(unittest.TestCase):
    def load(self, root, text_flags, data_flags):
        registry = {
            'schema_version': 1,
            'evidence_sha256': {'code.bin': sha(CODE),
                                'data.bin': sha(DATA)},
            'targets': {'node115': {'path': 'target.bin',
                                    'sha256': sha(TARGET),
                                    'size': len(TARGET)}},
            'windows': [{
                'id': 'w-code', 'target': 'node115', 'component': 'evm',
                'start': 0x1000, 'end': 0x1010, 'evidence': 'code.bin',
                'target_body_sha256': sha(CODE),
                'source': {'path': 'code.bin', 'encoding': 'binary',
                           'body_sha256': sha(CODE)},
            }],
            'data_windows': [{
                'id': 'w-data', 'target': 'node115', 'component': 'evm',
                'address': 0x3000, 'size': 16, 'section': '.rodata',
                'evidence': 'data.bin',
                'target_body_sha256': sha(DATA),
                'source': {'path': 'data.bin', 'encoding': 'binary',
                           'body_sha256': sha(DATA)},
            }],
        }
        (root / 'research').mkdir(parents=True, exist_ok=True)
        (root / 'provenance').mkdir(parents=True, exist_ok=True)
        (root / 'research/byte-windows.json').write_text(
            json.dumps(registry))
        (root / 'provenance/artifacts.json').write_text(json.dumps(
            {'files': [{'path': 'target.bin', 'sha256': sha(TARGET),
                        'size': len(TARGET)}]}))
        (root / 'target.bin').write_bytes(TARGET)
        (root / 'code.bin').write_bytes(CODE)
        (root / 'data.bin').write_bytes(DATA)
        components = [{'id': 'evm', 'artifact': 'node115'}]
        with mock.patch.object(
                byte_progress, 'sections',
                lambda data: sections(text_flags, data_flags)):
            return byte_progress.load_coverage(
                root, 'research/byte-windows.json', components)

    def test_allocated_sections_count(self):
        with tempfile.TemporaryDirectory() as folder:
            result = self.load(Path(folder), text_flags=6, data_flags=2)
            self.assertEqual(len(result['windows']), 1)
            self.assertEqual(len(result['data_windows']), 1)

    def test_non_allocated_text_is_not_the_denominator(self):
        with tempfile.TemporaryDirectory() as folder:
            with self.assertRaisesRegex(
                    ValueError, 'executable .text section'):
                self.load(Path(folder), text_flags=4, data_flags=2)

    def test_non_allocated_data_section_hosts_no_window(self):
        with tempfile.TemporaryDirectory() as folder:
            with self.assertRaisesRegex(
                    ValueError, 'declared file-backed section'):
                self.load(Path(folder), text_flags=6, data_flags=0)


if __name__ == '__main__':
    unittest.main()
