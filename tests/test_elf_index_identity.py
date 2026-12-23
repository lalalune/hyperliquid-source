"""elf_index reads one validated identity for the image it indexes.

The unwind header used to be trusted by name alone: its eh_frame_ptr
field was never read, so a header naming some other (or no) .eh_frame
still supplied the index; non-alloc/NOTE sections answered for
.eh_frame_hdr/.eh_frame; the section-name table could be any non-NOBITS
type; a release label could spell a path traversal; and generate()
accepted bool/float spellings of the retained count, crashed with a
bare KeyError on a malformed expected artifact, and dropped a dotted
output prefix's suffix so two prefixes wrote the same files.
"""
import hashlib
import mmap
from pathlib import Path
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from elf_index import generate, sections, target_for, unwind_index

NAMES = b'\0.text\0.init\0.eh_frame\0.eh_frame_hdr\0.shstrtab\0'
# Name offsets: .text=1, .init=7, .eh_frame=13, .eh_frame_hdr=23, .shstrtab=37.
HDR_VA = 0x402000
HDR_OFF = 0x3000
FRAME_VA = 0x401000


def build(*, eh_frame_ptr=FRAME_VA, header_type=1, header_flags=0x2,
          frame_type=1, frame_flags=0x2, shstrtab_type=3, shoff=64,
          duplicate_text=False):
    data = bytearray(0x4000)
    data[0:16] = b'\x7fELF\x02\x01\x01' + b'\0' * 9
    struct.pack_into('<HHIQQQIHHHHHH', data, 16,
                     2, 0x3E, 1, 0, 0, shoff, 0, 64, 0, 0, 64, 6, 5)

    def section(index, name, typ, flags, addr, off, size):
        struct.pack_into('<IIQQQQIIQQ', data, 64 + index * 64,
                         name, typ, flags, addr, off, size, 0, 0, 1, 0)

    section(1, 1, 1, 0x6, 0x400000, 0x1000, 0x800)       # .text
    # Second executable section: .init normally, a second .text when the
    # duplicate-name spelling is under test.
    section(2, 1 if duplicate_text else 7, 1, 0x6, 0x400800, 0x1800, 0x800)
    section(3, 13, frame_type, frame_flags, FRAME_VA, 0x2000, 0x100)
    section(4, 23, header_type, header_flags, HDR_VA, HDR_OFF, 20)
    section(5, 37, shstrtab_type, 0, 0, 64 + 6 * 64, len(NAMES))
    data[64 + 6 * 64:64 + 6 * 64 + len(NAMES)] = NAMES
    data[HDR_OFF:HDR_OFF + 4] = bytes([1, 0x1b, 0x03, 0x3b])
    # eh_frame_ptr is DW_EH_PE_pcrel|sdata4: relative to its own field.
    struct.pack_into('<i', data, HDR_OFF + 4, eh_frame_ptr - (HDR_VA + 4))
    struct.pack_into('<I', data, HDR_OFF + 8, 1)
    struct.pack_into('<ii', data, HDR_OFF + 12,
                     0x400100 - HDR_VA, 0x401010 - HDR_VA)
    return bytes(data)


class UnwindIdentityTests(unittest.TestCase):
    def test_valid_image_accepted(self):
        _, entries = unwind_index(build())
        self.assertEqual([(e['start'], e['section']) for e in entries],
                         [(0x400100, '.text')])

    def test_eh_frame_ptr_must_name_the_eh_frame(self):
        for ptr in (HDR_VA + 4, 0, FRAME_VA + 0x100, 0x500000):
            with self.subTest(ptr=hex(ptr)):
                with self.assertRaisesRegex(ValueError, 'eh_frame'):
                    unwind_index(build(eh_frame_ptr=ptr))

    def test_header_and_frame_must_be_alloc_progbits(self):
        for kwargs in ({'header_flags': 0}, {'header_type': 7},
                       {'frame_flags': 0}, {'frame_type': 7},
                       {'frame_type': 8}):
            with self.subTest(**kwargs):
                with self.assertRaises(ValueError):
                    unwind_index(build(**kwargs))

    def test_duplicate_executable_section_name_refused(self):
        with self.assertRaisesRegex(ValueError, 'Duplicate executable'):
            unwind_index(build(duplicate_text=True))

    def test_section_table_identity(self):
        self.assertEqual([s['name'] for s in sections(build())],
                         ['', '.text', '.init', '.eh_frame',
                          '.eh_frame_hdr', '.shstrtab'])
        for kwargs in ({'shstrtab_type': 1}, {'shstrtab_type': 8},
                       {'shoff': 0}):
            with self.subTest(**kwargs):
                with self.assertRaises(ValueError):
                    sections(build(**kwargs))
        for data in ('ELF', None, 42, list(build())):
            with self.subTest(data=type(data).__name__):
                with self.assertRaises(ValueError):
                    sections(data)

    def test_section_table_reads_every_image_type(self):
        # Corruption controls edit a bytearray and several tools map the target.
        image = build()
        expected = sections(image)
        self.assertEqual(sections(bytearray(image)), expected)
        self.assertEqual(sections(memoryview(image)), expected)
        with mmap.mmap(-1, len(image)) as mapped:
            mapped[:] = image
            self.assertEqual(sections(mapped), expected)


class ReleaseAndGenerateIdentityTests(unittest.TestCase):
    def test_target_for_exact_labels(self):
        self.assertEqual(target_for('115')[0], 'artifacts/node/115/hl-node')
        self.assertEqual(target_for('visor')[0],
                         'artifacts/visor/captured/hl-visor')
        for release in ('../../etc', '', '115 ', ' 115', '0115', 'node115',
                        None, 115, True):
            with self.subTest(release=release):
                with self.assertRaises(ValueError):
                    target_for(release)

    def test_generate_exact_count_and_artifact(self):
        data = build()
        digest = hashlib.sha256(data).hexdigest()
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / 'bin'
            binary.write_bytes(data)
            summary = generate(str(binary), str(Path(tmp) / 'out'),
                               expected_count=1,
                               expected_artifact={'path': 'x', 'size': len(data),
                                                  'sha256': digest})
            self.assertEqual(summary['unwind_entries'], 1)
            for count in (True, 1.0, '1', -1):
                with self.subTest(count=count):
                    with self.assertRaises(ValueError):
                        generate(binary, Path(tmp) / 'out',
                                 expected_count=count)
            for artifact in ({'sha256': digest}, {'size': len(data)},
                             {'size': float(len(data)), 'sha256': digest},
                             {'size': len(data), 'sha256': digest.upper()},
                             {'size': True, 'sha256': digest}, 'x', 42):
                with self.subTest(artifact=artifact):
                    with self.assertRaises(ValueError):
                        generate(binary, Path(tmp) / 'out',
                                 expected_artifact=artifact)

    def test_generate_output_prefix_identity(self):
        data = build()
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / 'bin'
            binary.write_bytes(data)
            generate(binary, Path(tmp) / 'a.b')
            self.assertTrue((Path(tmp) / 'a.b.tsv').is_file())
            self.assertTrue((Path(tmp) / 'a.b.json').is_file())
            self.assertFalse((Path(tmp) / 'a.tsv').exists())
            # The outputs must never overwrite the indexed binary itself.
            victim = Path(tmp) / 'victim.tsv'
            victim.write_bytes(data)
            with self.assertRaisesRegex(ValueError, 'overwrite'):
                generate(victim, Path(tmp) / 'victim')
            self.assertEqual(victim.read_bytes(), data)


if __name__ == '__main__':
    unittest.main()
