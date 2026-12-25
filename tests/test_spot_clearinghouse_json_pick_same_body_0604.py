"""pick() must not collapse same-body copies that differ in relocations (RE-007-node115-spot-clearinghouse-json-first)."""
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-007-node115-spot-clearinghouse-json-first'
spec = importlib.util.spec_from_file_location('spot_clearinghouse_json_pick_same_body_0604', PACKET / 'verify.py')
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)


def copy(symbol):
    return dict(body=b'\x90\x90\xc3', rel=[dict(offset=0, kind=4, addend=-4, symbol=symbol)],
                cfi=b'', lsda=b'', augmentation='')


class PickSameBody(unittest.TestCase):
    def test_same_body_different_relocations(self):
        good, bad = copy('good'), copy('bad')
        real_node, real_compare = packet.Node, packet.compare
        packet.Node = lambda: object()
        packet.compare = lambda node, c, f, loose=False: {'open': [] if f['rel'][0]['symbol'] == 'good' else [('bad', [], '0x0')]}
        try:
            # The matching copy comes first: keying hits by body alone kept
            # the last (non-matching) copy and never compared the two.
            built = {'case_fn': [good, bad]}
            self.assertIs(packet.pick(built, {'symbol': 'case_fn', 'bytes': 3}), good)
            # Truly identical copies still count as one.
            self.assertEqual(packet.pick({'case_fn': [good, copy('good')]}, {'symbol': 'case_fn', 'bytes': 3})['rel'], good['rel'])
        finally:
            packet.Node, packet.compare = real_node, real_compare


if __name__ == '__main__':
    unittest.main()
