"""Node #115 abci box height advance. Mutations stay in a copied image."""
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item
from elf_index import sections
from fde_extents import fde_extents
import height_advance_115 as packet

PACKET = ROOT / 'research/work-items/RE-008-height-advance-115/evidence.json'


class HeightAdvanceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        _, cls.fdes, _ = fde_extents(cls.data)
        cls.result = packet.bind(cls.data, cls.fdes)

    def test_census(self):
        self.assertEqual(self.result['height_advance_runs'], ['0x54838d3', '0x5483fd3'])
        self.assertEqual(self.result['layouts']['A']['called_once_from'], '0x5a04fe9 in wrapper 0x5a04e40')
        self.assertEqual(self.result['layouts']['B']['called_once_from'], '0x5a067ad in wrapper 0x5a06600')
        self.assertEqual(self.result['panic']['location'], 'l1/src/simulate_panic.rs:10:13')
        self.assertEqual(self.result['sha256'], packet.SHA256)
        self.assertFalse(self.result['gates_changed'])

    def test_committed_packet_matches(self):
        self.assertEqual(packet.render(self.result), PACKET.read_bytes())
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(packet.main(['--out', tmp, '--check']), 0)

    def test_check_does_not_rewrite_the_packet(self):
        # --check with the default --out used to generate straight
        # into the committed packet before comparing, so a stale
        # packet was silently overwritten by the check itself.
        before = PACKET.read_bytes()
        self.assertEqual(packet.main(['--check']), 0)
        self.assertEqual(PACKET.read_bytes(), before)
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(packet.main(['--out', tmp, '--check']), 0)
            self.assertFalse((Path(tmp) / 'evidence.json').exists())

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

    def test_inc_rejected(self):
        # inc rsi -> dec rsi (A)
        self._rejects(self._patch(0x54838d7 + 2, b'\xce'))

    def test_store_offset_rejected(self):
        # mov [r13+0x28], rdx -> [r13+0x20] (B)
        self._rejects(self._patch(0x5483fe5 + 3, b'\x20'))

    def test_saturation_rejected(self):
        # cmovne -> cmove (A)
        self._rejects(self._patch(0x54838e1 + 2, b'\x44'))

    def test_wrapper_call_rejected(self):
        # retarget the wrapper A call by one byte
        self._rejects(self._patch(0x5a04fe9 + 1, b'\x63'))

    def test_stop_flag_rejected(self):
        # test byte [r13+0x39b0], 1 -> 2
        self._rejects(self._patch(0x5483903 + 7, b'\x02'))

    def test_stop_byte_rejected(self):
        # cmp byte [r13+0x170a], 3 -> 4
        self._rejects(self._patch(0x5484016 + 7, b'\x04'))

    def test_panic_message_rejected(self):
        self._rejects(self._patch(0x7db393, b'E'))

    def test_begin_block_call_rejected(self):
        # call 0x54a9c70 -> next byte
        self._rejects(self._patch(0x5484194 + 1, b'\xd8'))



class ExactTypeControls(unittest.TestCase):
    def test_exact_operand_types(self):
        from unittest import mock
        class ResultDict(dict): pass
        class FdesList(list): pass
        data = bytes(64)
        run = bytes.fromhex(packet.ADVANCE_RUN)
        code = run + bytes(0x700 - len(run)) + run
        def fake_read(d, va, n):
            if va == packet.PANIC_MSG[0]: return packet.PANIC_MSG[1]
            if va == packet.LOC[1]: return packet.LOC[2]
            if va == packet.LOC[0] + 16:
                return struct.pack('<II', packet.LOC[3], packet.LOC[4])
            if va == packet.BB_PATH[0]: return packet.BB_PATH[1]
            return b''
        calls = {packet.BEGIN[k]: [packet.WRAPPER_CALL[k]] for k in ('A', 'B')}
        calls.update({bb: [site] for site, bb in packet.BEGIN_BLOCK.values()})
        frames = {}
        for k in ('A', 'B'):
            frames[packet.WRAPPER_CALL[k]] = packet.WRAPPER[k]
            frames[packet.HEIGHT_READ[k]] = packet.WRAPPER[k]
            frames[packet.BEGIN_BLOCK[k][0]] = packet.BEGIN[k]
        with mock.patch.object(packet, 'fixed', lambda *a: None), \
             mock.patch.object(packet, 'rip_target',
                               lambda d, va, p, l: next(x[3] for x in packet.REFERENCES if x[0] == va)), \
             mock.patch.object(packet, 'read_va', fake_read), \
             mock.patch.object(packet, 'relative_relocations',
                               lambda d: {packet.LOC[0]: packet.LOC[1]}), \
             mock.patch.object(packet, 'text', lambda d: (0x54838d3, code)), \
             mock.patch.object(packet, 'direct_calls', lambda d, target: calls[target]), \
             mock.patch.object(packet, 'frame', lambda f, va: frames[va]):
            self.assertEqual(packet.bind(data, [])['sha256'], packet.SHA256)
            for args in ((bytearray(data), []), (data, FdesList())):
                with self.assertRaises(ValueError):
                    packet.bind(*args)
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        with self.assertRaises(ValueError):
            packet.render(ResultDict(a=1))

    def test_render_exact_evidence_values(self):
        class IntSub(int): pass
        class StrSub(str): pass
        class ListSub(list): pass
        class DictSub(dict): pass
        class EqMeta(type):
            def __eq__(cls, other):
                return True

            __hash__ = type.__hash__

        class ForeignLeaf(metaclass=EqMeta):
            pass
        # bind() evidence is exact str/int/bool/None leaves in
        # exact list/dict containers with text keys; every other
        # spelling must refuse with ValueError, not render a
        # coerced packet or crash raw from json.dumps.
        for bad in ({'a': (1, 2)}, {'a': 1.5}, {'a': float('nan')},
                    {'a': IntSub(1)}, {'a': StrSub('x')},
                    {'a': ListSub([1])}, {'a': DictSub(b=1)},
                    {1: 'x'}, {True: 'x'}, {'a': b'x'},
                    {'a': {1, 2}}, {'a': [{'b': (1,)}]},
                    {'a': ForeignLeaf()}):
            with self.assertRaises(ValueError):
                packet.render(bad)
        cyclic = {}
        cyclic['a'] = cyclic
        cyclic_list = []
        cyclic_list.append(cyclic_list)
        for bad in (cyclic, {'a': cyclic_list}):
            with self.assertRaisesRegex(ValueError, 'acyclic'):
                packet.render(bad)
        shared = {'x': 1}
        packet.render({'a': shared, 'b': [shared]})
        self.assertEqual(
            packet.render({'a': [True, None, 'x', {'c': False}]}),
            b'{\n  "a": [\n    true,\n    null,\n    "x",\n'
            b'    {\n      "c": false\n    }\n  ]\n}\n')


class HeightAdvanceSurrogateRenderTest(unittest.TestCase):
    def test_render_refuses_surrogate_text(self):
        # Exact str keys/values were accepted without a UTF-8
        # check, so a lone surrogate rendered as the invalid
        # JSON escape for U+D800 instead of refusing.
        self.assertEqual(packet.render({'a': 'x'}),
                         b'{\n  "a": "x"\n}\n')
        for bad in ({'a': '\ud800'}, {'\ud800': 1}, {'a': ['\udfff']}):
            with self.assertRaises(ValueError):
                packet.render(bad)



class OutputAliasTests(unittest.TestCase):
    def test_report_name_aliased_to_binary_refuses(self):
        # A report name hardlinked/symlinked to the pinned
        # binary (or the binary filed under a report name)
        # would be truncated by the report write. Refusal
        # lands before mkdir or any output write, and the
        # binary bytes stay untouched.
        import importlib.util
        import os
        import sys
        import tempfile
        from pathlib import Path
        root_dir = Path(__file__).resolve().parents[1]
        sys.path[:0] = [str(root_dir), str(root_dir / 'tools')]
        spec = importlib.util.spec_from_file_location(
            'height_advance_115_alias_subject',
            root_dir / 'tools' / 'height_advance_115.py')
        subject = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(subject)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary = root / 'hl-node'
            binary.write_bytes(b'pinned-binary')
            for kind in ('hardlink', 'symlink'):
                output = root / ('out-' + kind)
                output.mkdir()
                if kind == 'hardlink':
                    os.link(binary, output / 'evidence.json')
                else:
                    os.symlink(binary, output / 'evidence.json')
                with self.assertRaisesRegex(
                        ValueError, 'overwrite the pinned binary'):
                    subject.generate(binary, output)
                self.assertEqual(binary.read_bytes(),
                                 b'pinned-binary')
            plain = root / 'plain'
            subject._refuse_output_alias(
                binary, plain, ('evidence.json',))
            self.assertFalse(plain.exists())


if __name__ == '__main__':
    unittest.main()
