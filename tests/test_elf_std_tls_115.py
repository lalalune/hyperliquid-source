import copy
import importlib.util
import json
from pathlib import Path
import unittest

PACKET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-node115-elf-std-tls'
spec = importlib.util.spec_from_file_location('std_tls', PACKET / 'map_tls.py')
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)


class StdTLS(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        saved = json.loads((PACKET/'records.json').read_bytes())
        cls.src, cls.result = saved['source'], saved['result']

    def test_complete_replay(self):
        self.assertEqual(self.result, audit.replay(self.src))
        self.assertEqual(self.result['positions']['7CONTEXT'], -1080)
        self.assertEqual(self.result['positions']['5DUMMY'], -4440)
        self.assertEqual(self.result['initializer_matches']['8'], [0, 48])

    def test_overlapping_slot(self):
        src = copy.deepcopy(self.src)
        src['tls']['7CONTEXT']['offset'] -= 8
        with self.assertRaisesRegex(ValueError, 'slot layout'):
            audit.replay(src)

    def test_ambiguous_initializer(self):
        # The 32-byte suffix also appears at zero. Moving the pair there
        # would place its one-byte waker variable outside the segment.
        refs = copy.deepcopy(self.result['anchors'])
        refs['5DTORS'] = [-4480]*9
        refs['5DUMMY'] = [-4488]
        init = bytes.fromhex(self.src['tdata'])
        with self.assertRaisesRegex(ValueError, 'slot layout'):
            audit.translate(self.src['tls'], refs, init, init[8:]+bytes(2816), 4480)

    def test_changed_initializer_and_inconsistent_anchor(self):
        init = bytes.fromhex(self.src['tdata'])
        target = bytes(40)+init+bytes(2768)
        refs = copy.deepcopy(self.result['anchors'])
        with self.assertRaisesRegex(ValueError, 'initializer'):
            audit.translate(self.src['tls'], refs, bytes(40), target, 4480)
        refs['5DTORS'][0] += 8
        with self.assertRaisesRegex(ValueError, 'inconsistent placement'):
            audit.translate(self.src['tls'], refs, init, target, 4480)
