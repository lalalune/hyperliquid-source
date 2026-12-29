import os
from pathlib import Path
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from elf_index import entry_file_offset, generate, sections, unwind_index

NAMES = b'\0.text\0.eh_frame\0.eh_frame_hdr\0.shstrtab\0'
# Name offsets inside NAMES: .text=1, .eh_frame=7, .eh_frame_hdr=17, .shstrtab=31.
HDR_VA = 0x402000
HDR_OFF = 0x3000


def build(entries):
    """Minimal ELF64-LE image whose .eh_frame_hdr lists the given (start, fde) pairs."""
    data = bytearray(0x4000)
    data[0:16] = b'\x7fELF\x02\x01\x01' + b'\0' * 9
    struct.pack_into('<HHIQQQIHHHHHH', data, 16,
                     2, 0x3E, 1, 0, 0, 64, 0, 64, 0, 0, 64, 5, 4)

    def section(index, name, typ, flags, addr, off, size):
        struct.pack_into('<IIQQQQIIQQ', data, 64 + index * 64,
                         name, typ, flags, addr, off, size, 0, 0, 1, 0)

    section(1, 1, 1, 0x6, 0x400000, 0x1000, 0x2000)      # .text
    section(2, 7, 1, 0x2, 0x401000, 0x2000, 0x100)       # .eh_frame
    section(3, 17, 1, 0x2, HDR_VA, HDR_OFF, 28)          # .eh_frame_hdr
    section(4, 31, 3, 0, 0, 64 + 5 * 64, len(NAMES))     # .shstrtab
    data[64 + 5 * 64:64 + 5 * 64 + len(NAMES)] = NAMES
    data[HDR_OFF:HDR_OFF + 4] = bytes([1, 0x1b, 0x03, 0x3b])
    # eh_frame_ptr: pcrel|sdata4 naming .eh_frame (0x401000) from its own field.
    struct.pack_into('<i', data, HDR_OFF + 4, 0x401000 - (HDR_VA + 4))
    struct.pack_into('<I', data, HDR_OFF + 8, len(entries))
    for i, (start, fde) in enumerate(entries):
        struct.pack_into('<ii', data, HDR_OFF + 12 + i * 8, start - HDR_VA, fde - HDR_VA)
    return bytes(data)


class UnwindIndexOrderingTests(unittest.TestCase):
    def test_duplicate_starts_rejected(self):
        data = build([(0x400100, 0x401010), (0x400100, 0x401020)])
        with self.assertRaisesRegex(ValueError, 'duplicate'):
            unwind_index(data)

    def test_duplicate_starts_rejected_by_generate(self):
        data = build([(0x400100, 0x401010), (0x400100, 0x401020)])
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / 'bin'
            binary.write_bytes(data)
            with self.assertRaisesRegex(ValueError, 'duplicate'):
                generate(binary, Path(tmp) / 'out')

    def test_strictly_increasing_starts_accepted(self):
        data = build([(0x400100, 0x401010), (0x400200, 0x401020)])
        _, entries = unwind_index(data)
        self.assertEqual([e['start'] for e in entries], [0x400100, 0x400200])
        self.assertEqual(entries[0]['next_index_upper_bound'], 0x400200)
        self.assertEqual(entries[1]['next_index_upper_bound'], 0x402000)

    def test_non_alloc_executable_section_is_not_loaded_code(self):
        data = bytearray(build([(0x400100, 0x401010)]))
        struct.pack_into('<Q', data, 24, 0x400100)  # e_entry inside .text
        struct.pack_into('<Q', data, 64 + 64 + 8, 0x4)  # .text: SHF_EXECINSTR, no SHF_ALLOC
        with self.assertRaisesRegex(ValueError, 'outside executable sections'):
            unwind_index(bytes(data))
        with self.assertRaisesRegex(ValueError, 'unambiguous executable'):
            entry_file_offset(bytes(data))

    def test_unsorted_starts_still_rejected(self):
        data = build([(0x400200, 0x401010), (0x400100, 0x401020)])
        with self.assertRaisesRegex(ValueError, 'not ordered'):
            unwind_index(data)

    def test_section_span_wrapping_u64_rejected(self):
        data = bytearray(build([(0x400100, 0x401010)]))
        # .text section header (index 1): address wraps past 2^64 with size 16.
        struct.pack_into('<Q', data, 64 + 64 + 16, (1 << 64) - 8)
        struct.pack_into('<Q', data, 64 + 64 + 32, 16)
        with self.assertRaisesRegex(ValueError, 'outside address space'):
            sections(bytes(data))

    def test_section_span_ending_at_u64_kept(self):
        data = bytearray(build([(0x400100, 0x401010)]))
        struct.pack_into('<Q', data, 64 + 64 + 16, (1 << 64) - 16)
        struct.pack_into('<Q', data, 64 + 64 + 32, 16)
        rows = sections(bytes(data))
        self.assertEqual(rows[1]['address'] + rows[1]['size'], 1 << 64)



class ExactExpectedArtifactTests(unittest.TestCase):
    def test_subclass_artifact_shapes_refused(self):
        from elf_index import _check_expected

        class Text(str):
            pass

        class Map(dict):
            pass

        valid = {'size': 3, 'sha256': 'a' * 64}
        _check_expected(None, None)
        _check_expected(2, valid)
        for artifact in [Map(valid), {'size': 3, 'sha256': Text('a' * 64)}]:
            with self.subTest(artifact=type(artifact).__name__):
                with self.assertRaisesRegex(
                        ValueError, 'Invalid expected artifact identity'):
                    _check_expected(None, artifact)

class HardlinkedOutputTests(unittest.TestCase):
    def test_hardlink_alias_of_binary_refused(self):
        # resolve() compares spellings: a hardlink of the binary at the
        # output name is the same inode under a different path, so the
        # TSV write used to overwrite the binary itself.
        data = build([(0x400100, 0x401010)])
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / 'bin'
            binary.write_bytes(data)
            for alias in ('out.tsv', 'out.json'):
                os.link(binary, Path(tmp) / alias)
                with self.subTest(alias=alias):
                    with self.assertRaisesRegex(
                            ValueError, 'overwrite the binary'):
                        generate(binary, Path(tmp) / 'out')
                    self.assertEqual(binary.read_bytes(), data)
                (Path(tmp) / alias).unlink()

    def test_hardlinked_outputs_refused(self):
        data = build([(0x400100, 0x401010)])
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / 'bin'
            binary.write_bytes(data)
            tsv = Path(tmp) / 'out.tsv'
            tsv.write_bytes(b'placeholder')
            os.link(tsv, Path(tmp) / 'out.json')
            with self.assertRaisesRegex(ValueError, 'alias each other'):
                generate(binary, Path(tmp) / 'out')
            self.assertEqual(binary.read_bytes(), data)
            self.assertEqual(tsv.read_bytes(), b'placeholder')

    def test_dangling_symlink_outputs_refused(self):
        # out.tsv -> out.json while out.json does not exist yet: stat()
        # follows the link to nothing, so the inode guard cannot see
        # the alias, and the summary write overwrote the TSV payload
        # through the link. The reverse link aliases the same way.
        data = build([(0x400100, 0x401010)])
        for link, target in (('out.tsv', 'out.json'), ('out.json', 'out.tsv')):
            with tempfile.TemporaryDirectory() as tmp:
                binary = Path(tmp) / 'bin'
                binary.write_bytes(data)
                try:
                    os.symlink(target, Path(tmp) / link)
                except OSError:
                    self.skipTest('symlinks unavailable')
                with self.subTest(link=link):
                    with self.assertRaisesRegex(
                            ValueError, 'alias each other'):
                        generate(binary, Path(tmp) / 'out')
                    self.assertEqual(binary.read_bytes(), data)
                    self.assertFalse((Path(tmp) / target).exists())

    def test_plain_outputs_still_written(self):
        data = build([(0x400100, 0x401010)])
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / 'bin'
            binary.write_bytes(data)
            summary = generate(binary, Path(tmp) / 'out')
            self.assertEqual(summary['unwind_entries'], 1)
            self.assertEqual(binary.read_bytes(), data)
            self.assertTrue((Path(tmp) / 'out.tsv').is_file())
            self.assertTrue((Path(tmp) / 'out.json').is_file())


if __name__ == '__main__':
    unittest.main()
