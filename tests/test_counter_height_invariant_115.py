"""Node #115 shared counter start value and compare order. Mutations stay in a copied image."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item
from elf_index import sections
from fde_extents import fde_extents
import counter_height_invariant_115 as packet

PACKET = ROOT / 'research/work-items/RE-008-counter-height-invariant-115/evidence.json'


class CounterHeightInvariantTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        _, cls.fdes, _ = fde_extents(cls.data)
        cls.result = packet.bind(cls.data, cls.fdes)

    def test_height_stores_range_exact(self):
        for make in (lambda: packet.height_stores(self.data, True, 1),
                     lambda: packet.height_stores(self.data, 0, 1.0),
                     lambda: packet.height_stores("image", 0, 1),
                     lambda: packet.height_stores(self.data, 1 << 64, 1),
                     lambda: packet.height_stores(self.data, 0, 1 << 64),
                     lambda: packet.height_stores(self.data, -1, 1)):
            with self.assertRaises(ValueError):
                make()
        self.assertEqual(packet.height_stores(self.data, 10, 5), [])

    def test_bytes_like_exact_spellings(self):
        class Image(bytes):
            pass
        self.assertEqual(packet._bytes_like(b'ab', 'image'), b'ab')
        self.assertEqual(packet._bytes_like(bytearray(b'ab'), 'image'),
                         bytearray(b'ab'))
        self.assertEqual(
            bytes(packet._bytes_like(memoryview(b'abcd').cast('H'), 'image')),
            b'abcd')
        for value in (Image(b'ab'), memoryview(b'abcd')[::2], [97, 98], 'ab'):
            with self.assertRaisesRegex(ValueError, 'bytes-like'):
                packet._bytes_like(value, 'image')
        with self.assertRaisesRegex(ValueError, 'bytes-like'):
            packet.height_stores(memoryview(self.data)[::2], 0, 1)

    def test_multidimensional_memoryview_image_refused(self):
        # cast("B") flattens a C-contiguous multi-dimensional (or
        # 0-d) view, so it must refuse instead of reading an image
        # spelling nobody supplied flat.
        flat = bytes(range(64))
        for view in (memoryview(flat).cast('B', shape=[8, 8]),
                     memoryview(flat).cast('B', shape=[64, 1]),
                     memoryview(b'a').cast('B', shape=[])):
            with self.assertRaisesRegex(ValueError, 'bytes-like'):
                packet._bytes_like(view, 'image')
        # Contiguous 1-D spellings still read as before, wide
        # formats in underlying bytes.
        self.assertEqual(
            bytes(packet._bytes_like(memoryview(flat), 'image')), flat)
        self.assertEqual(
            bytes(packet._bytes_like(
                memoryview(b'abcd').cast('H'), 'image')), b'abcd')

    def test_result(self):
        self.assertEqual(self.result['sha256'], packet.SHA256)
        self.assertTrue(self.result['wrapper_order']['height_read_precedes_step'])
        self.assertEqual(self.result['step_direct_callers'],
                         {'step_A': ['0x5a05fc9', '0x5a0901f'], 'step_B': ['0x5a077e1', '0x5a6c16a']})
        self.assertTrue(all(v == [] for v in self.result['height_store_census'].values()))

    def test_committed_packet_matches(self):
        self.assertEqual(packet.render(self.result), PACKET.read_bytes())
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(packet.main(['--out', tmp, '--check']), 0)

    def _offset(self, va):
        sec = next(s for s in sections(self.data)
                   if s['type'] != 8 and s['address'] <= va < s['address'] + s['size'])
        return sec['offset'] + va - sec['address']

    def _rejects(self, va, new):
        broken = bytearray(self.data)
        off = self._offset(va)
        broken[off:off + len(new)] = new
        with self.assertRaises(ValueError):
            packet.bind(bytes(broken), self.fdes)

    def test_counter_start_offset(self):
        # mov r15, [rax+0x28] -> [rax+0x30]
        self._rejects(0x5a6c0b2 + 3, b'\x30')

    def test_counter_store(self):
        # mov [rax+0x10], r15 -> [rax+0x18]
        self._rejects(0x5a6c0dc + 3, b'\x18')

    def test_wrapper_b_height_offset(self):
        # mov rax, [rdi+0x28] -> [rdi+0x30]
        self._rejects(0x5a06e1e + 3, b'\x30')

    def test_wrapper_b_tag(self):
        # cmp dword [r15], 2 -> 3
        self._rejects(0x5a06e2a + 3, b'\x03')

    def test_wrapper_b_step_target(self):
        # call 0x5a08720 -> 0x5a08721
        self._rejects(0x5a077e1 + 1, b'\x3b')

    def test_wrapper_a_compare(self):
        # cmp rax, rcx -> cmp rcx, rax
        self._rejects(0x5a0561a + 1, b'\x39\xc1')

    def test_wrapper_a_step_target(self):
        # call 0x5a07ec0 -> 0x5a07ec1
        self._rejects(0x5a05fc9 + 1, b'\xf3')

    def test_height_load_becomes_store(self):
        # mov rax, [rdi+0x28] (48 8b 47 28) -> mov [rdi+0x28], rax (48 89 47 28)
        self._rejects(0x5a06e1e + 1, b'\x89')



class ExactCounterHeightInvariantControls(unittest.TestCase):
    def test_exact_bind_and_render_operands(self):
        step = {'start': packet.STEP_A, 'end': packet.STEP_A}
        for args in ((bytearray(), []), (b'', ()), (b'', []), (b'', [step]),
                     (b'', [step, dict(step)])):
            with self.assertRaisesRegex(ValueError, 'bind requires'):
                packet.bind(*args)
        for bad in ({'a': (1,)}, {1: 'a'}, {'a': float('nan')}, [('a', 1)]):
            with self.assertRaisesRegex(ValueError, 'render requires'):
                packet.render(bad)

    def test_bind_fde_records_exact(self):
        # A str-subclass key hash-equals 'start' and an
        # int-subclass/float start compares equal to the step
        # address, so these spellings passed the step-extent
        # hit test; a non-dict record crashed raw in the ends
        # map. All must refuse with ValueError before any
        # image read.
        class Key(str):
            pass

        class Addr(int):
            pass

        genuine = [{'start': packet.STEP_A, 'end': packet.STEP_A + 0x100},
                   {'start': packet.STEP_B, 'end': packet.STEP_B + 0x100}]
        for bad in ([{Key('start'): packet.STEP_A,
                      'end': packet.STEP_A + 0x100}, genuine[1]],
                    [{'start': Addr(packet.STEP_A),
                      'end': packet.STEP_A + 0x100}, genuine[1]],
                    [{'start': float(packet.STEP_A),
                      'end': packet.STEP_A + 0x100}, genuine[1]],
                    [{'start': packet.STEP_A,
                      'end': Addr(packet.STEP_A + 0x100)}, genuine[1]],
                    genuine + [('start', 1)],
                    [{'start': packet.STEP_A, 'end': packet.STEP_A + 0x100,
                      1: 'extra'}, genuine[1]],
                    [{Key('start'): packet.STEP_A, 'start': packet.STEP_A,
                      'end': packet.STEP_A + 0x100}, genuine[1]],
                    genuine + [{'start': packet.STEP_A + 0x1000}]):
            with self.assertRaisesRegex(ValueError, 'bind requires'):
                packet.bind(b'', bad)


class CounterHeightInvariantRenderCycleTest(unittest.TestCase):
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



class PinnedConstants0515Test(unittest.TestCase):
    def test_pinned_constants_refused_0515(self):
        # STEP_A rebound bound another extent as step A,
        # FIXED mutated in place pinned another byte at
        # the counter-seed load, CALLS rebound spelled
        # another box-clone/step target, ASSERT_SLOT
        # rewritten bound another assert slot, and a
        # rewritten SHA256 was spelled by bind as the
        # target digest. The dicts could be mutated in
        # place and the names rebound or deleted
        # unchecked.
        names = ('SHA256', 'BUILD', 'BOX_CLONE', 'WRAPPER_A',
                 'WRAPPER_B', 'STEP_A', 'STEP_B', 'ASSERT_SLOT',
                 'FIXED', 'CALLS', 'ASSERT_CALL_B')
        saved = {name: getattr(packet, name) for name in names}
        try:
            for field in names:
                setattr(packet, field, 0)
                try:
                    with self.assertRaisesRegex(
                            ValueError, "not the pinned value"):
                        packet.render({'a': 1})
                finally:
                    setattr(packet, field, saved[field])
            packet.FIXED[0x5a6c0b2] = '90909090'
            try:
                with self.assertRaisesRegex(
                        ValueError, "not the pinned value"):
                    packet.height_stores(b'', 0, 0)
            finally:
                packet.FIXED[0x5a6c0b2] = saved['FIXED'][0x5a6c0b2]
            del packet.STEP_A
            with self.assertRaisesRegex(
                    ValueError, "not the pinned value"):
                packet.bind(b'', [])
        finally:
            for name, value in saved.items():
                setattr(packet, name, value)
        self.assertEqual(packet.render({'a': 1}),
                         b'{\n  "a": 1\n}\n')


if __name__ == '__main__':
    unittest.main()
