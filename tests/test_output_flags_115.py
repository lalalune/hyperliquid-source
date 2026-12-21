"""Node #115 output command-line flags and the setter's struct bytes. Mutations stay in a copied image."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item
from elf_index import sections
import output_flags_115 as packet

PACKET = ROOT / 'research/work-items/RE-008-output-flags-115/evidence.json'


class OutputFlagsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        cls.result = packet.bind(cls.data)

    def test_reader(self):
        reader = self.result['reader']
        self.assertEqual([c['subcommand'] for c in reader['callers']], ['run-non-validator', 'run-validator'])
        offsets = {l['name']: l['offset'] for l in reader['lookups']}
        self.assertEqual(offsets['disable-output-file-buffering'], '+0x1f')
        self.assertEqual(offsets['batch-by-block'], '+0x20')
        self.assertEqual(offsets['stream-with-block-info'], '+0x21')
        self.assertEqual(len(reader['lookups']), 14)
        self.assertEqual(self.result['sha256'], packet.SHA256)
        self.assertFalse(self.result['gates_changed'])

    def test_setter_gates(self):
        gates = [(g['setter_byte'], g['writer_name']) for g in self.result['setter']['gates']]
        self.assertEqual(gates[0], ('+0x19', 'node_trades'))
        self.assertEqual(gates[-1], ('+0x1f', 'system_and_core_writer_actions'))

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

    def test_flag_name_rejected(self):
        # disable-output-file-buffering -> disable-output-file-bufferinG
        self._rejects(self._patch(0x92ac06 + 28, b'G'))

    def test_lookup_store_rejected(self):
        # mov [rsp+0x7], al -> mov [rsp+0x6], al (disable-output-file-buffering result slot)
        self._rejects(self._patch(0x564d4d5 + 3, b'\x06'))

    def test_assembly_rejected(self):
        # mov [rbx+0x20], cl -> mov [rbx+0x21], cl
        self._rejects(self._patch(0x564d616 + 2, b'\x21'))

    def test_setter_global_byte_rejected(self):
        # cmp byte [rsi+0x20], 0 -> [rsi+0x1f]
        self._rejects(self._patch(0x51cf3da + 2, b'\x1f'))

    def test_setter_pair_rejected(self):
        # movzx edx, byte [rsi+0x21] -> [rsi+0x20]
        self._rejects(self._patch(0x51cf3cd + 3, b'\x20'))

    def test_gate_rejected(self):
        # cmp byte [rsp+0x14], 0 -> [rsp+0x15] (system_and_core_writer_actions gate)
        self._rejects(self._patch(0x51d0262 + 3, b'\x15'))

    def test_style_value_rejected(self):
        # actions-and-responses -> actions-and-responseS
        self._rejects(self._patch(0x454130 + 15, b'S'))

    def test_subcommand_tag_rejected(self):
        # mov qword [rbx], 3 -> 4
        self._rejects(self._patch(0x56551ef + 3, b'\x04'))


class ExactTypeControls(unittest.TestCase):
    def test_exact_operand_types(self):
        from unittest import mock
        class ResultDict(dict): pass
        targets = {}; reads = {}
        for i, (lea, name, length, call, callee, *_rest) in enumerate(packet.LOOKUPS):
            targets[lea] = 0x200000 + i * 0x100; targets[call] = callee
            reads[(targets[lea], length)] = name.encode()
        targets[0x56550ae] = 0x300000; targets[0x56550b6] = 0x300010
        reads[(0x300000, 16)] = b'run-non-validato'; reads[(0x300010, 1)] = b'r'
        reads[(0x300011, 15)] = bytes(15)
        targets[packet.STYLE_21[0][0]] = 0x400000; targets[packet.STYLE_21[1][0]] = 0x400100
        reads[(0x400000, 16)] = b'actions-and-resp'
        reads[(0x400100, 16)] = bytes(11) + b'onses'
        targets[0x51cf3e0] = packet.GLOBAL_SLOT
        targets[packet.SETTER_PANIC] = packet.PANIC_TEXT[0]
        reads[(packet.PANIC_TEXT[0], len(packet.PANIC_TEXT[1]))] = packet.PANIC_TEXT[1]
        for _t, _h, _o, je, lea, name_va, name in packet.GATES:
            targets[lea] = name_va; reads[(name_va, len(name))] = name.encode()
            reads[(je, 2)] = b'\x0f\x84'
        with mock.patch.object(packet, 'relative',
                               lambda d, slot: packet.READER if slot == packet.READER_SLOT else packet.SETTER), \
             mock.patch.object(packet, 'slot_calls',
                               lambda d, slot: [v for v, _t, _s in packet.SUBCOMMANDS]), \
             mock.patch.object(packet, 'fixed', lambda *a: None), \
             mock.patch.object(packet, 'rip_target', lambda d, va, p, l: targets[va]), \
             mock.patch.object(packet, 'read_va', lambda d, va, n: reads[(va, n)]):
            self.assertEqual(packet.bind(bytes(64))['sha256'], packet.SHA256)
            with self.assertRaises(ValueError):
                packet.bind(bytearray(64))
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        with self.assertRaises(ValueError):
            packet.render(ResultDict(a=1))

    def test_render_exact_evidence(self):
        # render emits the committed evidence.json shape bind returns:
        # exact dicts/text keys, exact lists, exact str/int/bool/None
        # leaves. Malformed spellings must refuse with ValueError, not
        # be silently rewritten by json.dumps (tuple -> array, int /
        # bool / None key -> text), emitted as invalid JSON
        # (NaN/Infinity, lone surrogate), or crash raw (bytes).
        class Text(str):
            pass

        class Items(list):
            pass

        class Mapping(dict):
            pass

        class Count(int):
            pass

        valid = {'reader': {'callers': [{'tag': 2,
                                          'subcommand': 'run-non-validator'}],
                             'lookups': [{'name': 'write-trades'}]},
                 'gates_changed': False, 'note': None}
        self.assertIn(b'"tag": 2', packet.render(valid))
        cyclic = {}
        cyclic['self'] = cyclic
        for bad in ({'a': (1, 2)}, {1: 'x'}, {True: 'x'}, {None: 'x'},
                    {'a': float('nan')}, {'a': float('inf')},
                    {'a': 1.5}, {'a': b'x'}, {'a': Text('x')},
                    {'a': Mapping(b=1)}, {'a': {'b': Items([1])}}, {'a': Count(1)},
                    {Text('a'): 1}, {'a': 'bad\ud800'},
                    {'a': [{'b': float('nan')}]}, cyclic):
            with self.assertRaises(ValueError):
                packet.render(bad)


if __name__ == '__main__':
    unittest.main()
