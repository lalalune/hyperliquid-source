"""Offline checks of the committed bodies: python3 -m unittest <this file>. The node is parsed, never run."""
import importlib.util
import json
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('join_check', HERE / 'check.py')
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)


class Packet(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = check.Target()
        cls.doc = json.loads((HERE / 'windows.json').read_text())
        cls.bodies = (HERE / 'bodies.bin').read_bytes()

    def test_bodies_and_destinations(self):
        check.verify(self.target, self.doc, self.bodies)

    def accepted(self, body, want, relocations):
        try:
            return check.compare(body, want, relocations)['relocation_qualified']
        except ValueError:  # a changed instruction around a thread-local field is refused outright
            return False

    def test_every_unmasked_byte_counts(self):
        for w in self.doc['windows']:
            at, n = w['source']['offset'], w['end'] - w['start']
            body, want = self.bodies[at:at + n], self.target.at(w['start'], n)
            self.assertTrue(self.accepted(body, want, w['relocations']))
            masked = {k for r in w['relocations'] for k in range(r['offset'] - (3 if 'relaxation' in r else 0), r['offset'] + 4)}
            for k in range(0, n, 7):
                if k not in masked:
                    bad = body[:k] + bytes([body[k] ^ 1]) + body[k + 1:]
                    self.assertFalse(self.accepted(bad, want, w['relocations']), hex(k))

    def test_wrong_destination_is_rejected(self):
        doc = json.loads(json.dumps(self.doc))
        doc['windows'][0]['relocations'][0]['reached'] = '0x0'
        with self.assertRaises(AssertionError):
            check.verify(self.target, doc, self.bodies)

    def test_no_registry_dependency(self):
        self.assertNotIn('registry+', (HERE / 'harness/Cargo.lock').read_text())


if __name__ == '__main__':
    unittest.main()
