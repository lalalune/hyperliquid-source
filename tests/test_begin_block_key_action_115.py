"""Node #115 begin_block A per-key action and record gates. Mutations stay in a copied image."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item
from elf_index import sections
from fde_extents import fde_extents
import begin_block_key_action_115 as packet

PACKET = ROOT / 'research/work-items/RE-008-begin-block-key-action-115/evidence.json'


class BeginBlockKeyActionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        _, cls.fdes, _ = fde_extents(cls.data)
        cls.result = packet.bind(cls.data, cls.fdes)

    def test_censuses(self):
        self.assertEqual(sorted(self.result['action']['call_sites']),
                         ['0x54c0345', '0x5588e32', '0x558b7c6', '0x558b9a0'])
        self.assertEqual(self.result['gate']['direct_calls'], 0)
        self.assertEqual(self.result['action']['locations']['0x648b990'],
                         'l1/src/dex_registry/clearinghouses.rs:11:29')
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

    def test_record_kind_rejected(self):
        # cmp byte [r13+0x3c], 4 -> 5
        self._rejects(self._patch(0x54c00ef + 4, b'\x05'))

    def test_flag_bit_rejected(self):
        # test byte [rax+0x7b8], 1 -> 2
        self._rejects(self._patch(0x54c00ff + 6, b'\x02'))

    def test_mode_compare_rejected(self):
        # cmp r8, 1 -> 2
        self._rejects(self._patch(0x55821b4 + 3, b'\x02'))

    def test_ring_stride_rejected(self):
        # imul rdi, rcx, 0xb8 -> 0xb0
        self._rejects(self._patch(0x5582279 + 3, b'\xb0'))

    def test_counter_offset_rejected(self):
        # mov [r13+0xab0], rax -> [r13+0xab8]
        self._rejects(self._patch(0x5583288 + 3, b'\xb8'))

    def test_counter_saturation_rejected(self):
        # cmove -> cmovne
        self._rejects(self._patch(0x5583284 + 2, b'\x45'))

    def test_gate_slot_rejected(self):
        # retarget the slot load at 0x54c010f
        self._rejects(self._patch(0x54c010f + 2, b'\x00\x00\x00\x00'))

    def test_gate_field_rejected(self):
        # cmp qword [rcx+0x10], 0 -> [rcx+0x18]
        self._rejects(self._patch(0x3693150 + 3, b'\x18'))



class ExactTypeControls(unittest.TestCase):
    def test_exact_operands(self):
        class Va(int):
            pass
        class Keys(list):
            pass
        class Text(str):
            pass
        class Got(tuple):
            pass
        class Map(dict):
            pass
        class Blob(bytes):
            pass
        data = packet.TARGET.read_bytes()
        rel = packet.relative_relocations(data)
        self.assertEqual(packet.location(data, rel, 0x648b990),
                         ('l1/src/dex_registry/clearinghouses.rs', 11, 29))
        self.assertEqual(packet.render({'b': 1}), b'{\n  "b": 1\n}\n')
        for fn, args in ((packet.location, (Blob(b''), {0: 100}, 0)),
                         (packet.location, (data, Map({0: 100}), 0)),
                         (packet.location, (data, {0: 100}, True)),
                         (packet.location, (data, {0: 100}, Va(0))),
                         (packet.bind, (Blob(b''), [])),
                         (packet.bind, (data, ())),
                         (packet.bind, (data, Keys([]))),
                         (packet.render, (Map({'b': 1}),)),
                         (packet.render, ([('b', 1)],))):
            with self.assertRaisesRegex(ValueError, 'exact'):
                fn(*args)

    def test_render_nested_exact(self):
        class Text(str):
            pass
        class Va(int):
            pass
        class Map(dict):
            pass
        self.assertEqual(
            packet.render({'a': [1, 'x', True, None, {'b': 2}]}),
            b'{\n  "a": [\n    1,\n    "x",\n    true,\n'
            b'    null,\n    {\n      "b": 2\n    }\n  ]\n}\n')
        for result in ({1: 'a'}, {'a': Text('x')}, {'a': [Va(1)]},
                       {'a': (1, 2)}, {'a': 1.5}, {'a': Map(b=1)},
                       {'a': b'x'}):
            with self.assertRaisesRegex(ValueError, 'exact'):
                packet.render(result)


class BeginBlockKeyActionRenderCycleTest(unittest.TestCase):
    def test_cyclic_evidence_refuses_shared_renders(self):
        # The recursive render check had no cycle guard: a cyclic
        # exact dict/list recursed until RecursionError instead of
        # refusing with ValueError. A shared acyclic sub-record
        # still renders in each place it appears.
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        shared = {'x': 1}
        self.assertEqual(
            packet.render({'a': shared, 'b': shared}),
            b'{\n  "a": {\n    "x": 1\n  },\n  "b": {\n    "x": 1\n  }\n}\n')
        cyclic = {}
        cyclic['self'] = cyclic
        with self.assertRaises(ValueError):
            packet.render(cyclic)
        loop = []
        loop.append(loop)
        with self.assertRaises(ValueError):
            packet.render({'a': loop})



def _pinned_constants_refused_1245():
    # ACTION/ACTION_END rebound moved the action extent, GATE/GATE_SLOT
    # rebound substituted the record gate, FIXED rebound skipped or
    # changed instruction-byte checks, CALL_SITES rebound changed the
    # caller census, LOCATIONS/LOCATION_LEAS rebound moved Location
    # records; any name deleted crashed raw or passed unchecked.
    import begin_block_key_action_115 as mod
    names = ('ACTION', 'ACTION_END', 'GATE', 'GATE_SLOT', 'FIXED',
             'CALL_SITES', 'LOCATIONS', 'LOCATION_LEAS')
    saved = {name: getattr(mod, name) for name in names}
    def refused():
        try:
            mod.render({'a': 1})
        except ValueError as exc:
            assert 'not the pinned value' in str(exc), exc
        else:
            raise AssertionError('tampered constant accepted')
    try:
        for field in names:
            setattr(mod, field, object())
            try:
                refused()
            finally:
                setattr(mod, field, saved[field])
        mod.LOCATIONS = {}
        try:
            refused()
        finally:
            mod.LOCATIONS = saved['LOCATIONS']
        del mod.ACTION
        try:
            refused()
        finally:
            mod.ACTION = saved['ACTION']
    finally:
        for name, value in saved.items():
            setattr(mod, name, value)
    assert mod.render({'a': 1}) == b'{\n  "a": 1\n}\n'
    assert mod.ACTION == 0x5582180
    assert mod.GATE == 0x3693030
    assert mod.GATE_SLOT == 0x64e7190
    assert mod.CALL_SITES[0x54c0345] == 0x54b66b0
    assert mod.FIXED[0x54c0345] == 'e8361e0c00'


class PinnedConstantsRefused1245(unittest.TestCase):
    def test_pinned_constants_refused_1245(self):
        _pinned_constants_refused_1245()

if __name__ == '__main__':
    unittest.main()
