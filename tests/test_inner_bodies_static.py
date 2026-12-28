import struct
import tempfile
import unittest
from pathlib import Path

from tools import inner_bodies_static as packet


ROOT = Path(__file__).resolve().parents[1]
ARTIFACT = ROOT / 'artifacts/node/115/hl-node'
PACKET_DIR = (ROOT / 'research/work-items/'
              'RE-006-node115-inner-bodies')


def _flip(data, offset):
    mutated = bytearray(data)
    mutated[offset] ^= 0xFF
    return bytes(mutated)


def _file_offset(data, va):
    """File offset of a virtual address, via the section table."""
    for sec in packet.sections(data):
        if sec['type'] != 8 and sec['address'] <= va \
                < sec['address'] + sec['size']:
            return sec['offset'] + (va - sec['address'])
    raise AssertionError(f'no section covers {va:#x}')


class InnerBodiesPacketTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = ARTIFACT.read_bytes()

    def test_generates_committed_packet_byte_for_byte(self):
        with tempfile.TemporaryDirectory() as tmp:
            packet.generate(self.data, tmp)
            generated = {p.name: p.read_bytes()
                         for p in Path(tmp).iterdir()}
        committed = {p.name: p.read_bytes()
                     for p in PACKET_DIR.iterdir()
                     if p.name != 'README.md' and p.name != 'MANIFEST.sha256'}
        self.assertEqual(set(generated), set(committed))
        for name in generated:
            self.assertEqual(generated[name], committed[name], name)

    def test_counters_and_verdict(self):
        with tempfile.TemporaryDirectory() as tmp:
            records = packet.generate(self.data, tmp)
        counters = records['counters']
        self.assertEqual(counters['bodies'], 21)
        self.assertEqual(counters['exported_bodies'], 14)
        self.assertEqual(counters['inner_bodies'], 2)
        self.assertEqual(counters['inner_call_sites'], 6)
        self.assertEqual(counters['producer_helpers'], 6)
        self.assertEqual(counters['producer_sites'], 14)
        self.assertEqual(counters['inspector_helpers'], 2)
        self.assertEqual(counters['inspector_stores'], 0)
        self.assertEqual(counters['inner_memcpy_slot_refs'], 0)
        self.assertEqual(counters['inner_non_frame_stores'], 24)
        for name in ('inner_ca', 'inner_s3'):
            inner = records['inner_bodies'][name]
            self.assertEqual(inner['memcpy_slot_refs'], [])
            self.assertEqual(inner['exit']['success']['tag_value'], 0)
            self.assertEqual(len(inner['exit']['success']['stores']), 6)
            self.assertEqual(inner['exit']['failure']['tag_value'], 1)
            self.assertEqual(
                sorted(inner['exit']['failure_arms'].values()),
                [2, 3, 3, 7, 7, 9])
        for name in ('help_e850', 'help_563'):
            self.assertEqual(
                records['producer_helpers'][name]['store_total'], 0)
        self.assertIn('zero-store serialised-form inspectors',
                      records['verdict'])

    def test_wrong_artifact_rejected_before_writing(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / 'out'
            with self.assertRaises(packet.PacketError):
                packet.generate(b'\x00' * 1024, out)
            self.assertFalse(out.exists())

    def test_digest_drift_in_inner_body(self):
        off = _file_offset(self.data, 0x2BBBBA0)
        with self.assertRaises(AssertionError):
            packet.analyze(_flip(self.data, off + 10))

    def test_pin_drift_at_inspector_site(self):
        # the pinned `call 0x5630000` at 0x558374b in bwc_b2
        off = _file_offset(self.data, 0x558374B)
        with self.assertRaises(AssertionError):
            packet.analyze(_flip(self.data, off))

    def test_drift_in_inspector_body(self):
        off = _file_offset(self.data, 0x5630000)
        with self.assertRaises(AssertionError):
            packet.analyze(_flip(self.data, off + 50))


class ExactWidthHelperTests(unittest.TestCase):
    """Exact qword/dword gates; synthetic, no artifact needed."""

    def _secs(self):
        return [{'type': 1, 'address': 0x1000, 'size': 16, 'offset': 0}]

    def test_section_bytes_exact_widths(self):
        data = bytes(range(16))
        self.assertEqual(
            packet._section_bytes(data, self._secs(), 0x1002, 0x1005),
            data[2:5])
        class Sub(int):
            pass
        for bad in (True, Sub(0x1000), float(0x1000), -1, 1 << 64):
            with self.assertRaises(ValueError):
                packet._section_bytes(data, self._secs(), bad, 0x1005)
            with self.assertRaises(ValueError):
                packet._section_bytes(data, self._secs(), 0x1000, bad)
        with self.assertRaises(ValueError):  # end < start
            packet._section_bytes(data, self._secs(), 0x1005, 0x1002)
        with self.assertRaises(ValueError):  # bytearray data
            packet._section_bytes(bytearray(data), self._secs(),
                                  0x1000, 0x1005)
        secs = self._secs()
        secs[0]['size'] = True
        with self.assertRaises(ValueError):
            packet._section_bytes(data, secs, 0x1000, 0x1005)

    def _dynsym_fixture(self):
        data = bytearray(256)
        struct.pack_into('<Q', data, 40, 128)   # e_shoff
        struct.pack_into('<H', data, 58, 64)    # e_shentsize
        struct.pack_into('<I', data, 128 + 40, 1)  # dynsym sh_link
        struct.pack_into('<I', data, 64 + 24, 1)   # entry 1 st_name
        data[112:120] = b'\0foo\0bar'
        secs = [{'type': 11, 'address': 0x1000, 'size': 48, 'offset': 64},
                {'type': 3, 'address': 0x2000, 'size': 8, 'offset': 112}]
        return bytes(data), secs

    def test_dynsym_name_exact_dword_index(self):
        data, secs = self._dynsym_fixture()
        self.assertEqual(packet._dynsym_name(data, secs, 1), 'foo')
        class Sub(int):
            pass
        for bad in (True, Sub(1), -1, 2, 1 << 32):
            with self.assertRaises(ValueError):
                packet._dynsym_name(data, secs, bad)

    def test_slot_refs_and_e8_exact_rows(self):
        rows = {0x1000: ('ff1500000000', 'call *0x1006(%rip)'),
                0x2000: ('e8fb0f0000', 'call 0x3000')}
        self.assertEqual(packet._slot_refs(rows, 0x1006), ([0x1000], []))
        self.assertEqual(packet._e8_target(rows, 0x2000), 0x3000)
        self.assertEqual(packet._hx(0x2a), '0x2a')
        for bad_rows, slot in (
                ({0x1000: ('FF1500000000', 'call')}, 0x1006),
                ({0x1000: ('ff15 00000000', 'call')}, 0x1006),
                ({True: ('ff1500000000', 'call')}, 0x1006),
                (rows, True), (rows, float(0x1006))):
            with self.assertRaises(ValueError):
                packet._slot_refs(bad_rows, slot)
        with self.assertRaises(ValueError):
            packet._e8_target({0x2000: ('e8fb0f00', 'call')}, 0x2000)
        with self.assertRaises(ValueError):
            packet._hx(True)



class DeletedModuleFieldTests(unittest.TestCase):
    def test_deleted_module_fields_refused(self):
        cases = [('_MASK64', lambda: packet._hx(1)), ('_STORE_BASES', lambda: packet._base_mnem('mov')), ('MEMCPY_SLOT', lambda: packet._memcpy_sites([])), ('hashlib', lambda: packet._digest(b'', [], 0, 0))]
        for field, call in cases:
            saved = getattr(packet, field)
            delattr(packet, field)
            try:
                with self.assertRaisesRegex(ValueError, 'missing field'):
                    call()
            finally:
                setattr(packet, field, saved)

class LastWriterXorSelfTests(unittest.TestCase):
    def _writer(self, text, reg):
        return packet._last_writer({0x1000: ('31c0', text)}, reg, 0x2000)

    def test_xor_self_zeroing_idiom_is_imm_zero(self):
        for text, reg in [('xor %eax,%eax', 'rax'), ('xor %rdx,%rdx', 'rdx'),
                          ('xor %r8d,%r8d', 'r8')]:
            got = self._writer(text, reg)
            self.assertEqual((got['form'], got['value']), ('imm', 0), text)

    def test_partial_xor_self_is_not_imm_zero_or_reg_copy(self):
        for text in ('xor %al,%al', 'xor %ax,%ax'):
            self.assertEqual(self._writer(text, 'rax')['form'], 'other', text)

    def test_xor_other_register_stays_reg(self):
        got = self._writer('xor %ecx,%eax', 'rax')
        self.assertEqual((got['form'], got['reg']), ('reg', 'ecx'))


if __name__ == '__main__':
    unittest.main()
