"""Node #115 move_token leg 0x54df920 and the 0x55817e0 early exit. Mutations stay in a copied image."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item
from elf_index import sections
from fde_extents import fde_extents
import move_token_leg_115 as packet

PACKET = ROOT / 'research/work-items/RE-008-move-token-leg-115/evidence.json'


class MoveTokenLegTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        _, cls.fdes, _ = fde_extents(cls.data)
        cls.result = packet.bind(cls.data, cls.fdes)

    def test_census(self):
        self.assertEqual(self.result['leg_0x54df920']['direct_calls'], 13)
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

    def test_short_balance_tag_rejected(self):
        # mov bp, 0x34 -> 0x35
        self._rejects(self._patch(0x54dfc05 + 2, b'\x35'))

    def test_overflow_tag_rejected(self):
        # mov bp, 0x106 -> 0x107
        self._rejects(self._patch(0x54dfbcd + 2, b'\x07'))

    def test_credit_direction_rejected(self):
        # add r14, r15 -> sub r14, r15
        self._rejects(self._patch(0x54dff8a, b'\x4d\x29\xfe'))

    def test_debit_field_rejected(self):
        # mov [r15+0x4a8], rax -> [r15+0x4b0]
        self._rejects(self._patch(0x54e012d + 3, b'\xb0'))

    def test_leg_selector_rejected(self):
        # cmp r15, 1 -> cmp r15, 3
        self._rejects(self._patch(0x54dfbe0 + 3, b'\x03'))

    def test_early_exit_arg_rejected(self):
        # mov [rsp], r12 -> mov [rsp], r13
        self._rejects(self._patch(0x5581bfe, b'\x4c\x89\x2c\x24'))

    def test_outer_ecx_rejected(self):
        # xor ecx, ecx -> xor edx, edx
        self._rejects(self._patch(0x558310a, b'\x31\xd2'))

    def test_location_rejected(self):
        # impl_ntl.rs line 70 -> 71
        self._rejects(self._patch(0x648ba50 + 16, b'\x47'))



class ExactTypeControls(unittest.TestCase):
    def test_exact_operand_types(self):
        from unittest import mock
        class ResultDict(dict): pass
        class FdesList(list): pass
        frames = {0x54dfc36: packet.LEG, 0x54e012d: packet.LEG, 0x5580d7e: packet.MOVE,
                  0x5581bfe: packet.CALLER, 0x558310a: packet.OUTER}
        with mock.patch.object(packet, 'fixed', lambda *a: None), \
             mock.patch.object(packet, 'call_target', lambda d, va: dict(packet.CALLS)[va]), \
             mock.patch.object(packet, 'rip_target',
                               lambda d, va, p, l: next(x[3] for x in packet.REFERENCES if x[0] == va)), \
             mock.patch.object(packet, 'relative_relocations', lambda d: dict(packet.SLOTS)), \
             mock.patch.object(packet, 'location', lambda d, r, va: packet.LOCATIONS[va]), \
             mock.patch.object(packet, 'frame', lambda f, va: frames[va]), \
             mock.patch.object(packet, 'direct_calls', lambda d, fn: []):
            self.assertEqual(packet.bind(bytes(64), [])['sha256'], packet.SHA256)
            for args in ((bytearray(64), []), (bytes(64), FdesList())):
                with self.assertRaises(ValueError):
                    packet.bind(*args)
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        with self.assertRaises(ValueError):
            packet.render(ResultDict(a=1))

    def test_location_and_render_exact_shapes(self):
        import struct
        from unittest import mock
        va, ptr = 0x100, 0x200
        img = bytearray(0x300)
        img[va + 8:va + 24] = struct.pack('<QII', 5, 11, 29)
        img[ptr:ptr + 5] = b'a.rs!'
        img2 = bytearray(0x300)
        img2[9:25] = struct.pack('<QII', 5, 11, 29)
        img2[ptr:ptr + 5] = b'a.rs!'

        def read_va(data, addr, size):
            if type(data) is not bytes or type(addr) is not int \
                    or type(size) is not int or size <= 0 \
                    or addr < 0 or addr + size > len(data):
                raise ValueError('read outside model memory')
            return data[addr:addr + size]

        class IntSub(int):
            pass

        class StrSub(str):
            pass

        class RelDict(dict):
            def __getitem__(self, key):
                return ptr

        class EqMeta(type):
            def __eq__(cls, other):
                return True

            __hash__ = type.__hash__

        class ForeignLeaf(metaclass=EqMeta):
            pass

        with mock.patch.object(packet, 'read_va', read_va):
            self.assertEqual(
                packet.location(bytes(img), {va: ptr}, va),
                ('a.rs!', 11, 29))
            for args in ((bytes(img), None, va), (bytes(img), [], va),
                         (bytes(img), {}, va),
                         (bytes(img), RelDict(), va),
                         (bytes(img2), {1: ptr}, True),
                         (bytes(img), {va: ptr}, IntSub(va)),
                         (bytes(img2), {True: ptr}, 1),
                         (bytes(img), {IntSub(va): ptr}, va)):
                with self.assertRaises(ValueError):
                    packet.location(*args)
        for bad in ({1: 'x'}, {True: 1}, {StrSub('a'): 1},
                    {'a': (1, 2)}, {'a': [1]}, {'a': 1.5},
                    {'a': float('nan')}, {'a': IntSub(1)},
                    {'a': object()}, {'a': b'x'},
                    {'a': RelDict(b=1)}, {'a': {1: 'x'}},
                    {'a': ForeignLeaf()}):
            with self.assertRaises(ValueError):
                packet.render(bad)
        cyclic = {}
        cyclic['a'] = cyclic
        with self.assertRaises(ValueError):
            packet.render(cyclic)
        self.assertEqual(
            packet.render({'gates_changed': False,
                           'leg': {'direct_calls': 13}}),
            b'{\n  "gates_changed": false,\n  "leg": {\n'
            b'    "direct_calls": 13\n  }\n}\n')


class MoveTokenLegSurrogateRenderTest(unittest.TestCase):
    def test_render_refuses_surrogate_text(self):
        # Exact str keys/values were accepted without a UTF-8
        # check, so a lone surrogate rendered as the invalid
        # JSON escape for U+D800 instead of refusing.
        self.assertEqual(packet.render({'a': 'x'}),
                         b'{\n  "a": "x"\n}\n')
        for bad in ({'a': '\ud800'}, {'\ud800': 1}, {'a': {'b': '\udfff'}}):
            with self.assertRaises(ValueError):
                packet.render(bad)


if __name__ == '__main__':
    unittest.main()
