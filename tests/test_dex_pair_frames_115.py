"""RE-007. The two price-pair families share source but call different #115 copies."""
import contextlib
import copy
import importlib.util
import io
import json
from pathlib import Path
import unittest


PACKET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-007-node115-dex-pair-iterator'
spec = importlib.util.spec_from_file_location('pair_frames', PACKET / 'frames.py')
frames = importlib.util.module_from_spec(spec)
spec.loader.exec_module(frames)


class PairFrameTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = frames.uw.load_target()
        cls.document = json.loads((PACKET / 'frames.json').read_bytes())
        cls.bodies = (PACKET / 'bodies.bin').read_bytes()

    def test_replay(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            frames.replay(self.node, self.document, self.bodies)
        self.assertIn('11 FDEs, 5501 bytes', out.getvalue())
        self.assertIn('fixed=5253, fields=62, internal edges=11', out.getvalue())

    def test_sibling_destinations_do_not_substitute(self):
        records = {r['start']: r for r in self.document['records']}
        addresses = {a: row['linked'] for a, row in records.items()}
        for start, sibling, delta in [(0x234d370, 0x5b97860, 78), (0x234d370, 0x5b97860, 497),
                                      (0x5b97860, 0x234d370, 791), (0x231e050, 0x5963a10, 96),
                                      (0x2bf2a60, 0x54cf1b0, 472), (0x54cf1b0, 0x2bf2a60, 208)]:
            with self.subTest(start=hex(start), field=delta):
                self.assertEqual(addresses[start], addresses[sibling])
                targets = {o['offset']: o['node'] for o in records[start]['operands']}
                source = {o['offset']: o['linked'] for o in records[start]['operands']}
                frames.check_edges(start, targets, source, addresses)
                targets[delta] = next(o['node'] for o in records[sibling]['operands'] if o['offset'] == delta)
                with self.assertRaises(ValueError):
                    frames.check_edges(start, targets, source, addresses)

    def test_probe_edge(self):
        records = {r['start']: r for r in self.document['records']}
        addresses = {a: row['linked'] for a, row in records.items()}
        row = records[0x234d370]
        targets = {o['offset']: o['node'] for o in row['operands']}
        source = {o['offset']: o['linked'] for o in row['operands']}
        source[78] = source[791]
        with self.assertRaisesRegex(ValueError, 'wrong source'):
            frames.check_edges(row['start'], targets, source, addresses)

    def test_corrupt_records(self):
        variants = [
            ('node_header', 0, lambda r: r['target_header'].__setitem__(0, -1)),
            ('probe_header', 0, lambda r: r['linked_header'].__setitem__(1, -1)),
            ('extra_mask', 0, lambda r: r['operands'].append(dict(offset=12))),
            ('arms', 0, lambda r: r['operands'][0]['arms'].reverse()),
            ('padding', 0, lambda r: r['object_frame'].update(cfa=r['object_frame']['cfa'] + '00000000')),
            ('cie', 0, lambda r: r['linked_frame'].update(cie='00')),
            ('lsda', 3, lambda r: r['linked_frame'].update(lsda=None)),
            ('landing', 3, lambda r: r['object_frame']['sites'][1].__setitem__(2, 0)),
        ]
        for name, index, corrupt in variants:
            with self.subTest(name=name):
                doc = copy.deepcopy(self.document)
                corrupt(doc['records'][index])
                with self.assertRaises(ValueError), contextlib.redirect_stdout(io.StringIO()):
                    frames.replay(self.node, doc, self.bodies)


if __name__ == '__main__':
    unittest.main()
