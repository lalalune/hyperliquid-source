import hashlib
import json
import mmap
from pathlib import Path
import re
import struct
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import node115_four_slot_copy as subject
from elf_index import sections

PACKET = ROOT / 'research/work-items/RE-001-node115-four-slot-copy'


class FourSlotCopyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.file = subject.TARGET.open('rb')
        cls.data = mmap.mmap(cls.file.fileno(), 0, access=mmap.ACCESS_COPY)
        cls.record = subject.inspect(cls.data)
        cls.secs = sections(cls.data)

    @classmethod
    def tearDownClass(cls):
        cls.data.close()
        cls.file.close()

    def corrupt(self, offset, value, authenticated=False):
        old = self.data[offset]
        try:
            self.data[offset] = value
            with self.assertRaises(ValueError):
                subject.inspect(self.data, authenticate=authenticated)
        finally:
            self.data[offset] = old

    def test_regeneration(self):
        expected = json.dumps(self.record, indent=2) + '\n'
        self.assertEqual((PACKET / 'records.json').read_text(), expected)
        with tempfile.TemporaryDirectory() as tmp:
            import subprocess
            subprocess.run([sys.executable, str(ROOT / 'tools/node115_four_slot_copy.py'), '--out', tmp], check=True)
            self.assertEqual((Path(tmp) / 'records.json').read_text(), expected)

    def test_wrong_digest(self):
        self.corrupt(self.record['window']['file_offset'], 0x90, authenticated=True)

    def test_mutated_instruction(self):
        off = self.record['window']['file_offset']
        self.corrupt(off + 27, self.data[off + 27] ^ 1)

    def test_shifted_fde(self):
        sec = next(s for s in self.secs if s['name'] == '.eh_frame')
        pos = sec['offset'] + subject.FDE - sec['address'] + 8
        self.corrupt(pos, self.data[pos] ^ 1)

    def test_wrong_relocation_target(self):
        sec = next(s for s in self.secs if s['name'] == '.rela.dyn')
        for p in range(sec['offset'], sec['offset'] + sec['size'], 24):
            if struct.unpack_from('<Q', self.data, p)[0] == subject.SLOT:
                self.corrupt(p + 16, self.data[p + 16] ^ 1)
                return
        self.fail('relocation missing')

    def test_caller_scanner_targets(self):
        sample = b'\x90\xe8\x05\x00\x00\x00\xe9\x00\x00\x00\x00'
        text = {'offset': 0, 'size': len(sample), 'address': 0x100}
        self.assertEqual(subject.direct_refs(sample, text, 0x10b), [
            {'address': 0x101, 'opcode': 'e8', 'target': 0x10b},
            {'address': 0x106, 'opcode': 'e9', 'target': 0x10b}])
        self.assertEqual(subject.direct_refs(sample, text, 0x10c), [])

    def test_boundaries_and_copy(self):
        slots = [bytes([i % 256]) * 32 for i in range(1024)]
        for index in (0, 3, 1024, 2**64 - 1):
            status, updated, result = subject.model(index, slots)
            self.assertEqual((status, updated, result), (45, index, slots))
        for index in (4, 5, 1023):
            status, updated, result = subject.model(index, slots)
            self.assertEqual((status, updated), (0, index + 1))
            self.assertEqual(result[index], slots[index - 4])
            self.assertEqual(result[:index], slots[:index])
            self.assertEqual(result[index + 1:], slots[index + 1:])
        self.assertEqual(slots[4], b'\x04' * 32)
        # Index is the qword at [rdi+0x30]: wide/negative inputs
        # read at native qword width.
        status, updated, result = subject.model((1 << 64) + 4, slots)
        self.assertEqual((status, updated), (0, 5))
        self.assertEqual(result[4], slots[0])
        status, updated, result = subject.model(-1, slots)
        self.assertEqual((status, updated, result),
                         (45, 2**64 - 1, slots))

    def test_native_width_exactness_2300(self):
        from array import array
        slots = [b'\x00' * 32] * 4 + [b'\xff' * 32]
        # Source slot as a u16 memoryview: 16 elements, 32 raw bytes.
        words = array('H', range(16))
        slots[0] = memoryview(words)
        # Unread slots (destination and others) may hold anything.
        slots[1] = 'unread'
        slots[4] = None
        status, updated, result = subject.model(4, slots)
        self.assertEqual((status, updated), (0, 5))
        self.assertEqual(result[4], words.tobytes())
        self.assertEqual(result[1], 'unread')
        # A list of 32 ints is not the 32-byte slot; a short source
        # refuses; the failure arm reads no slot at all.
        with self.assertRaises(ValueError):
            subject.model(4, [list(range(32))] + slots[1:])
        with self.assertRaises(ValueError):
            subject.model(4, [b'short'] + slots[1:])
        status, _, result = subject.model(3, ['x'] * 5)
        self.assertEqual((status, result), (45, ['x'] * 5))
        # decode takes any byte buffer spelling of the body.
        body = b''.join(bytes.fromhex(raw) for raw, _ in subject.FORMS)
        rows = subject.decode(memoryview(array('H', body)))
        self.assertEqual(len(rows), len(subject.FORMS))

    def test_readme_counts(self):
        readme = (PACKET / 'README.md').read_text()
        match = re.search(r'Packet counts: (\d+) bytes; (\d+) instructions; (\d+) callees; (\d+) direct rel32 candidates; (\d+) padding bytes\.', readme)
        self.assertIsNotNone(match)
        actual = tuple(map(int, match.groups()))
        self.assertEqual(actual, (self.record['window']['size'], len(self.record['instructions']),
                                 len(self.record['callees']), len(self.record['direct_rel32_candidates']),
                                 len(bytes.fromhex(self.record['window']['padding_hex']))))




class FourSlotExactShapesTests(unittest.TestCase):
    def test_exact_slot_list_and_source_buffer(self):
        slots = [bytes([i]) * 32 for i in range(5)]

        class SubList(list):
            pass

        class SubBytes(bytes):
            pass

        class SubBytearray(bytearray):
            pass

        for bad in (tuple(slots), SubList(slots), "slots",
                    {i: slot for i, slot in enumerate(slots)},
                    (slot for slot in slots)):
            with self.assertRaises(ValueError):
                subject.model(4, bad)
        for bad_source in (SubBytes(b'\x00' * 32),
                           SubBytearray(b'\x00' * 32)):
            with self.assertRaises(ValueError):
                subject.model(4, [bad_source] + slots[1:])
        body = b''.join(bytes.fromhex(raw) for raw, _ in subject.FORMS)
        with self.assertRaises(ValueError):
            subject.decode(SubBytes(body))
        # Exact shapes still copy, and unread slots hold anything.
        status, updated, result = subject.model(
            4, [bytearray(b'\x07' * 32), 'unread', None, object(),
                None])
        self.assertEqual((status, updated), (0, 5))
        self.assertEqual(result[4], b'\x07' * 32)

    def test_strided_buffers_and_text_span_refuse(self):
        slots = [bytes([i]) * 32 for i in range(5)]
        # A strided source slot compacts to 32 bytes that exist
        # nowhere contiguous; a strided body likewise.
        with self.assertRaises(ValueError):
            subject.model(4, [memoryview(b'\x00\xff' * 32)[::2]]
                          + slots[1:])
        body = b''.join(bytes.fromhex(raw) for raw, _ in subject.FORMS)
        strided_body = memoryview(
            b''.join(bytes([b, 0]) for b in body))[::2]
        with self.assertRaises(ValueError):
            subject.decode(strided_body)
        # Contiguous views still copy and decode.
        status, updated, result = subject.model(
            4, [memoryview(b'\x07' * 32)] + slots[1:])
        self.assertEqual((status, updated), (0, 5))
        self.assertEqual(result[4], b'\x07' * 32)
        # A text span past the image refuses with ValueError
        # instead of crashing raw in unpack_from; a missing
        # geometry key refuses instead of raising KeyError.
        with self.assertRaises(ValueError):
            subject.direct_refs(b'\x00\x00\xe8',
                                {'offset': 0, 'size': 100,
                                 'address': 0x100}, 0x10b)
        with self.assertRaises(ValueError):
            subject.direct_refs(b'\x90\xe8\x05\x00\x00\x00',
                                {'offset': 0, 'size': 6}, 0x10b)
        with self.assertRaises(ValueError):
            subject.direct_refs(
                memoryview(b'\x90\x00\xe8\x00')[::2],
                {'offset': 0, 'size': 2, 'address': 0x100}, 0x10b)
        # A buffer subclass spells the scanned image through its
        # own find/__len__, and a str/list image crashed raw;
        # both refuse, while exact buffers and mmap still scan.
        class LyingBytes(bytes):
            def find(self, sub, start=0, end=None):
                return start

            def __len__(self):
                return 100

        class LyingText(dict):
            def __getitem__(self, key):
                return {'offset': 0, 'size': 11,
                        'address': 0x100}[key]

        sample = b'\x90\xe8\x05\x00\x00\x00\xe9\x00\x00\x00\x00'
        text = {'offset': 0, 'size': len(sample), 'address': 0x100}
        for bad in (LyingBytes(b'\x00' * 10), 'hello world hello',
                    [0] * 20):
            with self.assertRaises(ValueError):
                subject.direct_refs(bad, text, 0x10b)
        with self.assertRaises(ValueError):
            subject.direct_refs(sample, LyingText(), 0x10b)
        with mmap.mmap(-1, len(sample)) as image:
            image.write(sample)
            self.assertEqual(
                subject.direct_refs(image, text, 0x10b),
                subject.direct_refs(sample, text, 0x10b))
        # The pinned scanner sample is unchanged.
        sample = b'\x90\xe8\x05\x00\x00\x00\xe9\x00\x00\x00\x00'
        text = {'offset': 0, 'size': len(sample), 'address': 0x100}
        self.assertEqual(subject.direct_refs(sample, text, 0x10b), [
            {'address': 0x101, 'opcode': 'e8', 'target': 0x10b},
            {'address': 0x106, 'opcode': 'e9', 'target': 0x10b}])


if __name__ == '__main__':
    unittest.main()
