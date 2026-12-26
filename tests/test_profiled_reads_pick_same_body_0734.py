"""RE-012-node115-profiled-reads-01 verify: pick() must not collapse same-body copies that differ in relocations."""
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-012-node115-profiled-reads-01'
spec = importlib.util.spec_from_file_location('pick_same_body_0734', PACKET / 'verify.py')
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)


def copy(symbol):
    return dict(body=b'\x90\x90\xc3', rel=[dict(offset=0, kind=4, addend=-4, symbol=symbol)],
                cfi=b'', lsda=b'', augmentation='')


class PickSameBody(unittest.TestCase):
    def test_same_body_different_relocations(self):
        good, bad = copy('good'), copy('bad')
        real_compare = packet.compare
        def strict(node, c, f):
            if f['rel'][0]['symbol'] != 'good':
                raise SystemExit('REJECT binding')
            return {}
        packet.compare = strict
        try:
            built = {'case_fn': [good, bad]}
            self.assertIs(packet.pick(object(), built, {'symbol': 'case_fn'}), good)
            self.assertEqual(packet.pick(object(), {'case_fn': [good, copy('good')]}, {'symbol': 'case_fn'})['rel'], good['rel'])
        finally:
            packet.compare = real_compare


if __name__ == '__main__':
    unittest.main()
