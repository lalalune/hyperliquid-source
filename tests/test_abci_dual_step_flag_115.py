"""Node #115 engine value flag +0x46d, its source and the two step results. Mutations stay in a copied image."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item
from elf_index import sections
from fde_extents import fde_extents
import abci_dual_step_flag_115 as packet

PACKET = ROOT / 'research/work-items/RE-008-abci-dual-step-flag-115/evidence.json'


class AbciDualStepFlagTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        _, cls.fdes, _ = fde_extents(cls.data)
        cls.result = packet.bind(cls.data, cls.fdes)

    def test_flag_paths(self):
        census = self.result['direct_call_census']
        self.assertEqual(census['0x56141f0'], ['0x5a08485'])
        self.assertEqual(census['0x56150d0'], ['0x5a08ce5'])
        self.assertEqual(census['0x5a08f80'], ['0x5a6c5f8'])
        self.assertIn('constant 0', self.result['flag_source']['value'])
        self.assertFalse(self.result['results_in_run']['compared'])
        self.assertEqual(self.result['flag_in_steps']['hour_buckets'], [h // 3 for h in range(24)])
        self.assertEqual(self.result['sha256'], packet.SHA256)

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

    def test_flag_offset_rejected(self):
        # movzx ebp, byte [r14+0x46d] -> [r14+0x46e]
        self._rejects(self._patch(0x5a0836d + 4, b'\x6e'))

    def test_bucket_divisor_rejected(self):
        # imul ecx, ecx, 0xab -> 0xac
        self._rejects(self._patch(0x5a083bc + 2, b'\xac'))

    def test_body_flag_mask_rejected(self):
        # and esi, 1 -> and esi, 3
        self._rejects(self._patch(0x561f9d8 + 2, b'\x03'))

    def test_body_skip_rejected(self):
        # test esi, esi; je -> jne
        self._rejects(self._patch(0x4d98c63 + 1, b'\x85'))

    def test_tar_text_rejected(self):
        self._rejects(self._patch(packet.TAR_TEXT[0], b'x'))

    def test_poller_read_offset_rejected(self):
        # movzx eax, byte [rbx+0xb00] -> [rbx+0xb01]
        self._rejects(self._patch(0x2aebfa6 + 3, b'\x01'))

    def test_b_engine_flag_rejected(self):
        # mov byte [rsp+0x16ad], 0 -> 1
        self._rejects(self._patch(0x5a6c157 + 7 - 1, b'\x01'))

    def test_setter_zero_rejected(self):
        # #5892 build run: mov byte [rbx+0xa8], 0 -> 1
        self._rejects(self._patch(0x2aebb5c + 6, b'\x01'))


class HourBucketExactTypeTest(unittest.TestCase):
    def test_hour_bucket_requires_exact_byte(self):
        class Invented(int):
            def __and__(self, other):
                return 23

        for value in (True, Invented(0), 3.0, -1, 256):
            with self.subTest(value=repr(value)):
                with self.assertRaises(ValueError):
                    packet.hour_bucket(value)
        self.assertEqual([packet.hour_bucket(h) for h in range(24)],
                         [h // 3 for h in range(24)])



from unittest import mock


class TruncatedInputRegressionTests(unittest.TestCase):
    def _bind(self, data=b'xx', fdes=None, short_len=False, setter=None):
        if fdes is None:
            fdes = []
        if setter is None:
            setter = {'setter_bytes': {'0x18': 'constant 0'}}

        def fake_read_va(d, va, n):
            if va in (packet.TAR_TEXT[0] - 1, packet.PRUNE_TEXT[0] - 1):
                return b'' if short_len else bytes([len(packet.TAR_TEXT[1]) if va == packet.TAR_TEXT[0] - 1 else len(packet.PRUNE_TEXT[1])])
            for tva, text in (packet.TAR_TEXT, packet.PRUNE_TEXT, packet.SLOW_NAME):
                if va == tva:
                    return text
            raise ValueError('no va')

        census = {packet.SPAWN_A: [0x5A08485], packet.SPAWN_B: [0x5A08CE5]}
        with mock.patch.object(packet, 'fixed', lambda *a: None), \
                mock.patch.object(packet, 'rip_target', lambda d, va, p, l: next(x[3] for x in packet.REFERENCES if x[0] == va)), \
                mock.patch.object(packet, 'relative_relocations', lambda d: dict(packet.RELOCS)), \
                mock.patch.object(packet, 'read_va', fake_read_va), \
                mock.patch.object(packet, 'direct_calls', lambda d, t: census.get(t, [])), \
                mock.patch.object(packet.output_flags_path_115, 'bind', return_value=setter):
            return packet.bind(data, fdes)

    def test_bind_refuses_aliased_operands_and_short_reads(self):
        self.assertEqual(self._bind()['flag_source']['value'], 'setter argument byte +0x18 = constant 0 (#5892 tool)')
        with self.assertRaises(ValueError):
            self._bind(data=bytearray(b'xx'))
        with self.assertRaises(ValueError):
            self._bind(fdes='not-a-list')
        with self.assertRaises(ValueError):
            self._bind(short_len=True)
        with self.assertRaises(ValueError):
            self._bind(setter={'setter_bytes': []})

    def test_render_rejects_fabricated_values(self):
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        for bad in ({'a': b'x'}, {1: 'a'}, {'a': 1.5}, {'a': [{'b': b'x'}]}):
            with self.assertRaises(ValueError):
                packet.render(bad)

    def test_render_refuses_non_dict(self):
        with self.assertRaises(ValueError):
            packet.render('x')


class RenderCycleTest(unittest.TestCase):
    def test_cyclic_evidence_refuses(self):
        # Cyclic exact dicts/lists recursed in render's check()
        # until RecursionError; exact acyclic evidence (including a
        # shared sub-record) renders the same.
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



class ExactTypeControls(unittest.TestCase):
    def test_exact_operand_types(self):
        class ResultDict(dict): pass
        class FdesList(list): pass
        for args in ((bytearray(64), []), (bytes(64), FdesList())):
            with self.assertRaises(ValueError):
                packet.bind(*args)
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        with self.assertRaises(ValueError):
            packet.render(ResultDict(a=1))


class AbciDualStepFlagSurrogateRenderTest(unittest.TestCase):
    def test_render_refuses_surrogate_text(self):
        # Exact str keys/values were accepted without a UTF-8
        # check, so a lone surrogate rendered as the invalid
        # JSON escape for U+D800 instead of refusing.
        self.assertEqual(packet.render({'a': 'x'}),
                         b'{\n  "a": "x"\n}\n')
        for bad in ({'a': '\ud800'}, {'\ud800': 1}, {'a': ['\udfff']}):
            with self.assertRaises(ValueError):
                packet.render(bad)

if __name__ == '__main__':
    unittest.main()
