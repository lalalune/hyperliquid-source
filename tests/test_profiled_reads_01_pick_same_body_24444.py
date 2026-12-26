"""pick() must not collapse same-body copies that differ in relocations (RE-012-node115-profiled-reads-01)."""
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-012-node115-profiled-reads-01'
spec = importlib.util.spec_from_file_location('profiled_reads_01_pick_24444', PACKET / 'verify.py')
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)


def copy(symbol):
    return dict(body=b'\x90\x90\xc3', rel=[dict(offset=0, kind=4, addend=-4, symbol=symbol)],
                cfi=b'', lsda=b'', augmentation='')


class PickSameBody(unittest.TestCase):
    def test_same_body_different_relocations(self):
        good, bad = copy('good'), copy('bad')
        real_compare = packet.compare

        def fits(node, c, f):
            if f['rel'][0]['symbol'] != 'good':
                raise SystemExit('REJECT mismatch')

        packet.compare = fits
        try:
            # The matching copy comes first: keying hits by body alone kept
            # the last (non-matching) copy and never compared the two.
            built = {'case_fn': [good, bad]}
            self.assertIs(packet.pick(object(), built, {'symbol': 'case_fn'}), good)
            # Truly identical copies still count as one.
            self.assertEqual(packet.pick(object(), {'case_fn': [good, copy('good')]}, {'symbol': 'case_fn'})['rel'], good['rel'])
        finally:
            packet.compare = real_compare

    def test_ambiguous_and_non_matching_copies_rejected(self):
        good, other, bad = copy('good'), copy('also-good'), copy('bad')
        real_compare = packet.compare
        try:
            # Two distinct copies that both pass the strict comparison stay ambiguous.
            packet.compare = lambda node, c, f: None
            with self.assertRaises(SystemExit) as cm:
                packet.pick(object(), {'case_fn': [good, other]}, {'symbol': 'case_fn'})
            self.assertIn('different bodies', str(cm.exception))
            # Two distinct copies that both fail the strict comparison leave none.
            def reject(node, c, f):
                raise SystemExit('REJECT mismatch')
            packet.compare = reject
            with self.assertRaises(SystemExit) as cm:
                packet.pick(object(), {'case_fn': [bad, copy('worse')]}, {'symbol': 'case_fn'})
            self.assertIn('different bodies', str(cm.exception))
        finally:
            packet.compare = real_compare


if __name__ == '__main__':
    unittest.main()
