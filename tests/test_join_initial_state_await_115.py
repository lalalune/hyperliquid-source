"""Node #115 await side of initial_slow_state_for_join. Mutations stay in a copied image."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item
from elf_index import sections
from fde_extents import fde_extents
import join_initial_state_await_115 as packet

PACKET = ROOT / 'research/work-items/RE-008-join-initial-state-await-115/evidence.json'


class JoinInitialStateAwaitTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        _, cls.fdes, _ = fde_extents(cls.data)
        cls.result = packet.bind(cls.data, cls.fdes)

    def test_bound_facts(self):
        r = self.result
        self.assertEqual(r['spawn']['location'], 'base/src/lu.rs:116:5')
        self.assertIn('startup.rs:337:49', r['await']['error'])
        self.assertIn('startup.rs:206:37', r['invalid_starting_height']['panic'])
        self.assertEqual(r['function']['direct_callers'],
                         [['0x2af0a5f', '0x2af0660'], ['0x2cbc06b', '0x2cbbbe0']])
        self.assertEqual(r['sha256'], packet.SHA256)
        self.assertFalse(r['gates_changed'])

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

    def test_spawn_name_rejected(self):
        # initial_slow_state_for_join -> Initial_...
        self._rejects(self._patch(0x60601e, b'I'))

    def test_handle_slot_rejected(self):
        # mov [rbx+0x3f0], rax -> [rbx+0x3f8]
        self._rejects(self._patch(0x2b42621 + 3, b'\xf8'))

    def test_pending_state_rejected(self):
        # mov byte [rax], 3 -> 4
        self._rejects(self._patch(0x2b42655 + 2, b'\x04'))

    def test_error_branch_rejected(self):
        # jne -> je on the result word
        self._rejects(self._patch(0x2b4269d + 1, b'\x84'))

    def test_height_compare_rejected(self):
        # cmp rdx, [rbx+0x48] -> [rbx+0x50]
        self._rejects(self._patch(0x2b42764 + 3, b'\x50'))

    def test_location_line_rejected(self):
        # startup.rs:337 -> 338
        self._rejects(self._patch(0x64480b8 + 16, b'\x52'))

    def test_unwrap_message_rejected(self):
        # mov esi, 0x2b -> 0x2c
        self._rejects(self._patch(0x2b42c2b + 1, b'\x2c'))

    def test_warn_message_rejected(self):
        # running non-validator -> Running
        self._rejects(self._patch(0x605fe1, b'R'))


class ExactShapeTests(unittest.TestCase):
    def test_pinned_tables_read_only(self):
        with self.assertRaises(TypeError):
            packet.FIXED[0x2b41b96] = '00'
        with self.assertRaises(TypeError):
            packet.STRINGS[0x60601e] = b'x'
        with self.assertRaises(TypeError):
            packet.LOCATIONS[0x6447158] = ('x', 1, 1)

    def test_location_exact_qwords(self):
        with self.assertRaisesRegex(ValueError, 'exact qword'):
            packet.location(b'', {}, True)
        with self.assertRaisesRegex(ValueError, 'exact qword'):
            packet.location(b'', {0x6447158: True}, 0x6447158)
        with self.assertRaisesRegex(ValueError, 'exact qword'):
            packet.location(b'', {0x6447158: float(0x442e9e)}, 0x6447158)

    def test_call_census_exact_targets(self):
        for targets in ((), (packet.AWAIT_FN, packet.AWAIT_FN), (True,), (float(packet.SPAWN),)):
            with self.assertRaisesRegex(ValueError, 'call target'):
                packet.call_census(b'', targets)



class ExactJoinInitialStateAwaitControls(unittest.TestCase):
    def test_exact_data_and_render_operands(self):
        for fn, args in ((packet.location, (bytearray(), {}, 0x6447158)),
                         (packet.call_census, (bytearray(), (packet.SPAWN,))),
                         (packet.bind, (bytearray(), [])), (packet.bind, (b'', ()))):
            with self.assertRaisesRegex(ValueError, 'requires exact'):
                fn(*args)
        for bad in ({'a': (1,)}, {1: 'a'}, {'a': float('nan')}, [('a', 1)]):
            with self.assertRaisesRegex(ValueError, 'render requires'):
                packet.render(bad)


class JoinInitialStateAwaitRenderCycleTest(unittest.TestCase):
    def test_render_refuses_cyclic_evidence(self):
        # Exact shapes were checked recursively with no cycle
        # tracking, so a cyclic exact dict/list died with
        # RecursionError, not ValueError.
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



class DeletedModuleFieldTests(unittest.TestCase):
    def test_deleted_module_fields_refused(self):
        cases = [('struct', lambda: packet.location(b'', {}, 0)), ('re', lambda: packet.call_census(b'', (1,))), ('FIXED', lambda: packet.bind(b'', [])), ('json', lambda: packet.render({}))]
        for field, call in cases:
            saved = getattr(packet, field)
            delattr(packet, field)
            try:
                with self.assertRaisesRegex(ValueError, 'missing field'):
                    call()
            finally:
                setattr(packet, field, saved)

if __name__ == '__main__':
    unittest.main()
