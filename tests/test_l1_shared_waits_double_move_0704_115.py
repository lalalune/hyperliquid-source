"""l1-shared moves: an unpublished type waits even when agreed/peer, and a twice-moved window undoes both moves."""
import importlib.util
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-node115-l1-shared-binary-inventory'
sys.path.insert(0, str(PACKET))
import l1_shared_inventory as I  # noqa: E402


def row(owner, evidence, start='0x1000'):
    return {'start': start, 'bytes': '10', 'owner_on_main': owner, 'decision': 'owned',
            'strength': 'strong', 'rule': 'R1', 'evidence': evidence}


class WaitsScope(unittest.TestCase):
    def scope(self, r, agreed=()):
        return list(I.moves([r], set(agreed)))[0][4]

    def test_unpublished_type_waits_even_when_agreed_or_peer(self):
        ev = 'variant reader of the enum QuorumStatus {Q(value), N}'
        self.assertEqual(self.scope(row('foundation', ev), agreed={'0x1000'}), 'waits')
        self.assertEqual(self.scope(row('transport', ev)), 'waits')

    def test_a_longer_type_name_is_not_the_unpublished_type(self):
        self.assertEqual(self.scope(row('foundation', 'reader of QuorumStatusReader')), 'now')


class DoubleMoveUndo(unittest.TestCase):
    def test_before_undoes_both_moves_of_a_window(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            shutil.copy(PACKET / 'l1_shared_moves.py', td / 'l1_shared_moves.py')
            (td / 'moved.tsv').write_text(
                'start\tbytes\twindow_id\told_owner\tnew_owner\trule\tstrength\tevidence\n'
                '0x1000\t10\tw1\tabci\tl1-shared\tR1\tstrong\tfirst\n'
                '0x1000\t10\tw1\tl1-shared\tfoundation\tR1\tstrong\tsecond\n')
            spec = importlib.util.spec_from_file_location('l1_shared_moves_0704', td / 'l1_shared_moves.py')
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            out, = mod.before([{'id': 'w1', 'component': 'foundation'}])
            self.assertEqual(out['component'], 'abci')


if __name__ == '__main__':
    unittest.main()
