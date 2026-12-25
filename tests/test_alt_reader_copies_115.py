"""Second copies matched by the consensus-evm-alt slot: two map readers, a books reader and the clearinghouse state."""
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import unittest

ITEMS = Path(__file__).resolve().parents[1] / 'research/work-items'


def load(packet, script):
    spec = importlib.util.spec_from_file_location(packet.replace('-', '_'), ITEMS / packet / script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class BoundPackets(unittest.TestCase):
    def check(self, packet, sizes, rejected):
        v = load(packet, 'verify.py')
        node = v.Node()
        record, functions = v.load()
        v.replay(node, record, functions)
        self.assertEqual({m['address']: m['bytes'] for m in record['models']}, sizes)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            v.controls(node)
        self.assertIn('controls rejected: %d ' % rejected, out.getvalue())

    def test_string_rows(self):
        self.check('RE-001-node115-alt-hinted-string-rows-5981140', {'0x5981140': 814, '0x5987bc0': 838}, 14)

    def test_clearinghouse_state(self):
        self.check('RE-015-node115-alt-clearinghouse-state-4d53a50', {'0x4d53a50': 1522}, 8)


class BooksReader(unittest.TestCase):
    def test_books_reader(self):
        packet = 'RE-001-node115-alt-books-seed-3f862c0'
        c = load(packet, 'check.py')
        target, document = c.Target(), json.loads((ITEMS / packet / 'windows.json').read_text())
        bodies = (ITEMS / packet / 'bodies.bin').read_bytes()
        with contextlib.redirect_stdout(io.StringIO()):
            c.verify(target, document, bodies)
            document['windows'][0]['relocations'][0]['reached'] = '0x0'
            with self.assertRaises(AssertionError):
                c.verify(target, document, bodies)


if __name__ == '__main__':
    unittest.main()
