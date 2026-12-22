"""Node #115 fast_abci_engine step and block-step sampler gate. Mutations stay in a copied image."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item
from elf_index import sections
import fast_abci_engine_115 as packet

PACKET = ROOT / 'research/work-items/RE-008-fast-abci-engine-115/evidence.json'


class FastAbciEngineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        cls.result = packet.bind(cls.data)

    def test_step_triggers(self):
        step = self.result['step_0x5a08720']
        self.assertIn('exchange.rs:607:17', step['freeze_below_height_panics'])
        self.assertIn("'freeze' (6)", step['label'])
        self.assertIn("'periodic' (8)", step['label'])
        self.assertEqual(self.result['sha256'], packet.SHA256)
        self.assertFalse(self.result['gates_changed'])

    def test_sampler_gate(self):
        self.assertEqual(self.result['sampler_sites'],
                         {'0x5486544': 0, '0x5a067ec': 1, '0x5a06b29': 2, '0x5a06e11': 3, '0x5a0784c': 4})
        self.assertIn('0x8000000000000001', self.result['setter_optionals']['none'])
        self.assertEqual(self.result['displacement_counts']['0x5a06600'], {'0x12a0': 9, '0x12d8': 0})

    def test_committed_packet_matches(self):
        self.assertEqual(packet.render(self.result), PACKET.read_bytes())
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(packet.main(['--out', tmp, '--check']), 0)

    def _patch(self, va, new):
        sec = next(s for s in sections(self.data)
                   if s['type'] != 8 and s['address'] <= va < s['address'] + s['size'])
        off = sec['offset'] + va - sec['address']
        broken = bytearray(self.data)
        broken[off:off + len(new)] = new
        return bytes(broken)

    def _rejects(self, data):
        with self.assertRaises(ValueError):
            packet.bind(data)

    def test_freeze_compare_rejected(self):
        # jb (freeze < height -> panic) -> jbe
        self._rejects(self._patch(0x5a08773 + 1, b'\x86'))

    def test_assertion_text_rejected(self):
        # freeze_height >= ... -> freeze_height <= ...
        self._rejects(self._patch(packet.ASSERTION[0] + 32, b'<'))

    def test_label_length_rejected(self):
        # lea rcx, [rax*2+6] -> [rax*2+7]
        self._rejects(self._patch(0x5a0885b + 4, b'\x07'))

    def test_sampler_none_rejected(self):
        # movabs rax, 0x8000000000000001 -> 0x8000000000000002
        self._rejects(self._patch(0x5486523 + 2, b'\x02'))

    def test_sampler_offset_rejected(self):
        # cmp [rdi+0x12a0] -> [rdi+0x12d8] at the tag-1 site
        self._rejects(self._patch(0x5a067ca + 3, b'\xd8'))

    def test_sampler_tag_rejected(self):
        # mov esi, 4 -> mov esi, 5
        self._rejects(self._patch(0x5a07847 + 1, b'\x05'))

    def test_setter_none_rejected(self):
        # lea rax, [rbp+1] -> [rbp+2]
        self._rejects(self._patch(0x51d08bc + 3, b'\x02'))

    def test_fifteen_rejected(self):
        # 15.0 -> 15.5 (0x402f000000000000)
        self._rejects(self._patch(0x51d0874 + 8, b"\x2f"))

    def test_exact_types_refused(self):
        class EvilBytes(bytes):
            def __getitem__(self, key):
                return b'XX'

        class EvilInt(int):
            pass

        class EvilDict(dict):
            pass

        # A bytes subclass can make pinned reads lie; bytearray is
        # mutable under the binder. Neither is the captured image.
        self._rejects(EvilBytes(self.data))
        self._rejects(bytearray(self.data))
        with self.assertRaises(ValueError):
            packet.read_va(self.data, True, 2)
        with self.assertRaises(ValueError):
            packet.read_va(self.data, 0, True)
        with self.assertRaises(ValueError):
            packet.read_va(self.data, EvilInt(0), 2)
        with self.assertRaises(ValueError):
            packet.read_va(self.data, 2, -1)
        with self.assertRaises(ValueError):
            packet.rip_target(self.data, 0, EvilBytes(b'\xe8'), 5)
        with self.assertRaises(ValueError):
            packet.direct_callers(self.data, EvilInt(packet.STEP))
        with self.assertRaises(ValueError):
            packet.disp_count(self.data, 0, 16, True)
        with self.assertRaises(ValueError):
            packet.render(EvilDict(self.result))
        # Exact spellings still work.
        self.assertEqual(packet.render(self.result), PACKET.read_bytes())

    def test_engine_value_offset_rejected(self):
        # lea rbx, [r15+0x450] -> [r15+0x458]
        self._rejects(self._patch(0x5a067a0 + 3, b'\x58'))



class RangeFastEngineTest(unittest.TestCase):
    @staticmethod
    def _elf():
        import struct as _struct
        shstr = b'\x00.text\x00.rela.dyn\x00.shstrtab\x00'
        text = bytearray(0x100)
        text[0:5] = b'\xe8' + _struct.pack('<i', -0x500000)
        text[0x10:0x15] = b'\xe8' + _struct.pack('<i', 0x100)
        rela = (_struct.pack('<QQq', 0x401000, 8, -5)
                + _struct.pack('<QQq', 0x401008, 8, 0x402000))
        data = bytearray(0x1000)
        data[0:6] = b'\x7fELF\x02\x01'
        data[6] = 1
        _struct.pack_into('<Q', data, 40, 0x800)
        _struct.pack_into('<HHH', data, 58, 64, 4, 3)
        data[0x100:0x200] = text
        data[0x200:0x200 + len(rela)] = rela
        data[0x300:0x300 + len(shstr)] = shstr

        def sh(i, name, typ, flags, addr, off, size):
            _struct.pack_into('<IIQQQQIIQQ', data, 0x800 + i * 64,
                              name, typ, flags, addr, off, size, 0, 0, 1, 0)
        sh(0, 0, 0, 0, 0, 0, 0)
        sh(1, 1, 1, 6, 0x400000, 0x100, 0x100)
        sh(2, 7, 4, 2, 0x401000, 0x200, len(rela))
        sh(3, 17, 3, 0, 0, 0x300, len(shstr))
        return bytes(data)

    def test_zero_size_read_refused(self):
        elf = self._elf()
        with self.assertRaises(ValueError):
            packet.read_va(elf, 0x400100, 0)
        with self.assertRaises(ValueError):
            packet.read_va(elf, 0x400010, 0)
        self.assertEqual(packet.read_va(elf, 0x400010, 5),
                         bytes.fromhex('e800010000'))

    def test_targets_and_disp_bounded(self):
        elf = self._elf()
        with self.assertRaises(ValueError):
            packet.rip_target(elf, 0x400000, b'\xe8', 5)
        with self.assertRaises(ValueError):
            packet.disp_count(elf, 0x400000, 0x400100, -1)
        with self.assertRaises(ValueError):
            packet.direct_callers(elf, -1)
        with self.assertRaises(ValueError):
            packet.relative_relocations(elf)
        self.assertEqual(packet.rip_target(elf, 0x400010, b'\xe8', 5), 0x400115)
        self.assertEqual(packet.disp_count(elf, 0x400000, 0x400100, 0x100), 1)
        self.assertEqual(packet.direct_callers(elf, 0x400115), [0x400010])

    def test_duplicate_relative_relocation_refused(self):
        import struct as _struct
        elf = bytearray(self._elf())
        # Rela entries sit at file offset 0x200 (24 bytes each):
        # give the first a valid addend, then point the second at
        # the same slot with a different addend. The duplicate
        # must refuse instead of overwriting the first target.
        _struct.pack_into('<q', elf, 0x200 + 16, 0x402000)
        _struct.pack_into('<Q', elf, 0x200 + 24, 0x401000)
        _struct.pack_into('<q', elf, 0x200 + 24 + 16, 0x403000)
        with self.assertRaises(ValueError):
            packet.relative_relocations(bytes(elf))
        # The single-entry spelling still resolves.
        _struct.pack_into('<Q', elf, 0x200 + 24, 0x401008)
        self.assertEqual(packet.relative_relocations(bytes(elf)),
                         {0x401000: 0x402000, 0x401008: 0x403000})


class FastAbciEngineSurrogateRenderTest(unittest.TestCase):
    def test_render_refuses_surrogate_text(self):
        # Exact str keys/values were accepted without a UTF-8
        # check, so a lone surrogate rendered as the invalid
        # JSON escape for U+D800 instead of refusing.
        self.assertEqual(packet.render({'a': 'x'}), b'{\n  "a": "x"\n}\n')
        for bad in ({'a': '\ud800'}, {'\ud800': 1}, {'a': ['\udfff']}):
            with self.assertRaises(ValueError):
                packet.render(bad)

if __name__ == '__main__':
    unittest.main()
