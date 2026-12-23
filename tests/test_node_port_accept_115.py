import importlib.util
import json
from pathlib import Path
import unittest

PACKET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-i3912-node-port-accept'
spec = importlib.util.spec_from_file_location('node_port_accept_check', PACKET / 'check.py')
C = importlib.util.module_from_spec(spec)
spec.loader.exec_module(C)


@unittest.skipUnless((C.ROOT / C.U.TARGET).stat().st_size > 1 << 20, 'node #115 is not checked out')
class NodePortAccept(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = C.Node()
        cls.doc, cls.body = json.loads((PACKET / 'records.json').read_text()), (PACKET / 'body.bin').read_bytes()

    def test_replay_and_controls(self):
        C.check(self.doc, self.body, self.node, quiet=True)
        self.assertEqual(C.controls(self.doc, self.body, self.node), 60)

    def test_unwind_and_extent(self):
        for change in (dict(unwind=dict(self.doc['unwind'], cfa='00')), dict(size=C.SIZE - 1), dict(start=C.START + 1)):
            with self.assertRaises(ValueError):
                C.check(dict(self.doc, **change), self.body, self.node, quiet=True)


if __name__ == '__main__':
    unittest.main()
