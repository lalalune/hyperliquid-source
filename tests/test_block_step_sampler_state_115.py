"""Node #115 block-step sampler state and 15-second gate. Mutations stay in a copied image."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item
from elf_index import sections
from fde_extents import fde_extents
import block_step_sampler_state_115 as packet

PACKET = ROOT / 'research/work-items/RE-008-block-step-sampler-state-115/evidence.json'


class BlockStepSamplerStateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        _, cls.fdes, _ = fde_extents(cls.data)
        cls.result = packet.bind(cls.data, cls.fdes)

    def test_census(self):
        samplers = self.result['samplers']
        self.assertEqual(samplers['0x5b298d0']['direct_calls'], 18)
        self.assertEqual(samplers['0x5b298d0']['caller_frames'], ['0x54a9c70'])
        self.assertEqual(samplers['0x5b2a130']['direct_calls'], 5)
        self.assertEqual(samplers['0x5b2a130']['caller_frames'], ['0x54864a0', '0x5a06600'])
        self.assertIn('group_and_seq_sampler.rs:169:10', samplers['shared']['observer'])
        self.assertEqual(self.result['sha256'], packet.SHA256)
        self.assertFalse(self.result['gates_changed'])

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
            packet.bind(data, self.fdes)

    def test_interval_rejected(self):
        # movabs rax, 15.0 -> 16.0 (0x4030000000000000)
        self._rejects(self._patch(0x51d0874 + 8, b'\x30'))

    def test_gate_offset_a_rejected(self):
        # sampler A lea rdi, [rbx+0x20] -> [rbx+0x28]
        self._rejects(self._patch(0x5b29a03 + 3, b'\x28'))

    def test_gate_offset_b_rejected(self):
        # sampler B lea rdi, [rbx+0x20] -> [rbx+0x28]
        self._rejects(self._patch(0x5b2a263 + 3, b'\x28'))

    def test_gate_exit_rejected(self):
        # je -> jne at the gate result in sampler B
        self._rejects(self._patch(0x5b2a272 + 1, b'\x85'))

    def test_ring_stride_rejected(self):
        # lea rcx, [rax+0x268] -> [rax+0x260]
        self._rejects(self._patch(0x5b2a3b7 + 3, b'\x60'))

    def test_second_value_offset_rejected(self):
        # cmp [rbx+0x12d8], rax -> [rbx+0x12a0]
        self._rejects(self._patch(0x54ab455 + 3, b'\xa0'))

    def test_location_line_rejected(self):
        # group_and_seq_sampler.rs:169 -> 170
        self._rejects(self._patch(packet.LOCATION + 16, b'\xaa'))

    def test_setter_branch_rejected(self):
        # je 0x51d08bc -> jne (None when set)
        self._rejects(self._patch(0x51d085b, b'\x75'))


class ExactShapeTests(unittest.TestCase):
    def test_pinned_table_read_only(self):
        with self.assertRaises(TypeError):
            packet.FIXED[0x51d0856] = '00'

    def test_read_va_exact_qword_and_size(self):
        for va, size in ((True, 1), (0x1000, True), (0x1000, 0), (0x1000, -1),
                         (0x1000, 1.0), ((1 << 64) - 1, 2)):
            with self.assertRaisesRegex(ValueError, 'exact'):
                packet.read_va(b'', va, size)

    def test_fixed_and_rip_target_exact_shapes(self):
        for expect in ('', '0', 'zz', '48 c1', b'48c1'):
            with self.assertRaisesRegex(ValueError, 'exact lowercase hex'):
                packet.fixed(b'', 0x1000, expect)
        with self.assertRaisesRegex(ValueError, 'exact bytes'):
            packet.rip_target(b'', 0x1000, bytearray(b'\xe8'), 5)
        with self.assertRaisesRegex(ValueError, 'rel32'):
            packet.rip_target(b'', 0x1000, b'\xe8', 4.0)

    def test_direct_calls_and_frames_exact(self):
        with self.assertRaisesRegex(ValueError, 'exact qword'):
            packet.direct_calls(b'', True)
        frame = packet.frame_starts([{'start': 0x1000, 'end': 0x1100}])
        self.assertEqual(frame(0x1000), (0x1000, 0x1100))
        with self.assertRaisesRegex(ValueError, 'exact qword'):
            frame(True)
        with self.assertRaisesRegex(ValueError, 'overlap'):
            packet.frame_starts([{'start': 0x1000, 'end': 0x1100},
                                 {'start': 0x1080, 'end': 0x1200}])


class ExactShapeTests_pr13196(unittest.TestCase):
    def test_pinned_table_read_only(self):
        with self.assertRaises(TypeError):
            packet.FIXED[0x51d0856] = '00'

    def test_read_va_exact_qword_and_size(self):
        for va, size in ((True, 1), (0x1000, True), (0x1000, 0), (0x1000, -1),
                         (0x1000, 1.0), ((1 << 64) - 1, 2)):
            with self.assertRaisesRegex(ValueError, 'exact'):
                packet.read_va(b'', va, size)

    def test_fixed_and_rip_target_exact_shapes(self):
        for expect in ('', '0', 'zz', '48 c1', b'48c1'):
            with self.assertRaisesRegex(ValueError, 'exact lowercase hex'):
                packet.fixed(b'', 0x1000, expect)
        with self.assertRaisesRegex(ValueError, 'exact bytes'):
            packet.rip_target(b'', 0x1000, bytearray(b'\xe8'), 5)
        with self.assertRaisesRegex(ValueError, 'rel32'):
            packet.rip_target(b'', 0x1000, b'\xe8', 4.0)

    def test_direct_calls_and_frames_exact(self):
        with self.assertRaisesRegex(ValueError, 'exact qword'):
            packet.direct_calls(b'', True)
        frame = packet.frame_starts([{'start': 0x1000, 'end': 0x1100}])
        self.assertEqual(frame(0x1000), (0x1000, 0x1100))
        with self.assertRaisesRegex(ValueError, 'exact qword'):
            frame(True)
        with self.assertRaisesRegex(ValueError, 'overlap'):
            packet.frame_starts([{'start': 0x1000, 'end': 0x1100},
                                 {'start': 0x1080, 'end': 0x1200}])



    def test_data_bind_render_exact(self):
        class FdesList(list):
            pass
        class ResultDict(dict):
            pass
        for fn, args in ((packet.read_va, (bytearray(64), 0x1000, 1)),
                         (packet.fixed, (bytearray(64), 0x1000, '90')),
                         (packet.rip_target, (bytearray(64), 0x1000, b'\xe8', 5)),
                         (packet.relative_relocations, (bytearray(64),)),
                         (packet.text, (bytearray(64),)),
                         (packet.direct_calls, (bytearray(64), 0x1000)),
                         (packet.bind, (bytearray(64), [])),
                         (packet.bind, (bytes(64), FdesList()))):
            with self.assertRaisesRegex(ValueError, 'exact'):
                fn(*args)
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        with self.assertRaisesRegex(ValueError, 'exact dict'):
            packet.render(ResultDict(a=1))



class PinnedConstants0115Tests(unittest.TestCase):
    def test_pinned_constants_refused_0115(self):
        # A rebound RELATIVE/SHA256 recorded another target
        # identity; SAMPLER_*/GATE*/CLOCK*/OBSERVER*/
        # LOCATION/SOURCE=0 spelled that census, slot or
        # Location at address 0; NONE/STATE_SIZE=0 spelled
        # the clear state/size as 0; FIXED={} skipped every
        # pinned instruction check and REFERENCES=()
        # skipped every rip-relative reference check.
        saved = {name: getattr(packet, name) for name in (
            'RELATIVE', 'SHA256', 'SAMPLER_A', 'SAMPLER_B',
            'GATE_SLOT', 'GATE', 'CLOCK_SLOT', 'CLOCK',
            'OBSERVER_SLOT', 'OBSERVER', 'LOCATION', 'SOURCE',
            'NONE', 'STATE_SIZE', 'FIXED', 'REFERENCES')}
        try:
            for field in saved:
                bad = ('' if field in ('RELATIVE', 'SHA256') else
                       {} if field == 'FIXED' else
                       () if field in ('SOURCE', 'REFERENCES')
                       else 0)
                setattr(packet, field, bad)
                try:
                    with self.assertRaisesRegex(
                            ValueError, 'not the pinned value'):
                        packet.bind(b'', [])
                finally:
                    setattr(packet, field, saved[field])
        finally:
            for name, value in saved.items():
                setattr(packet, name, value)
        self.assertEqual(
            packet.SHA256,
            'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301')
        self.assertEqual(packet.STATE_SIZE, 0x38)
        self.assertEqual(packet.FIXED[0x51d0856], '807c241300')

if __name__ == '__main__':
    unittest.main()
