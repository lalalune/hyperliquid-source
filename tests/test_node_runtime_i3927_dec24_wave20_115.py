"""RE-012 #3927 dec24 wave 20: committed bodies against node #115, with corruption controls."""
import importlib.util
from pathlib import Path
import unittest

PACKET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-i3927-node-runtime-dec24-wave20'
SPEC = importlib.util.spec_from_file_location('nr_dec24_wave20_verify', PACKET / 'verify.py')
verify = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(verify)


class NodeRuntimeDec24Wave20(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = verify.Elf(verify.TARGET)
        cls.doc, cls.bodies = verify.committed()

    def test_windows_match_and_controls_reject(self):
        blob, records = verify.analyse(self.bodies, self.target)
        self.assertEqual(records, self.doc['records'])
        self.assertEqual((len(records), sum(r['length'] for r in records)), (2, 1600))
        result = verify.controls(blob, records, self.target)
        self.assertEqual(result['structural_controls_rejected'], 12)

    def test_changed_body_is_rejected(self):
        body, rows, name = self.bodies['in_worker']
        bad = dict(self.bodies, in_worker=(bytes([body[0] ^ 1]) + body[1:], rows, name))
        with self.assertRaises(SystemExit):
            verify.analyse(bad, self.target)

    def test_other_thread_local_rewrite_is_rejected(self):
        body, rows, name = self.bodies['in_worker']
        at = next(r['offset'] for r in rows if r['kind'] == verify.TLS)
        for bad, names in ((body[:at - 1] + bytes([body[at - 1] ^ 8]) + body[at:], rows),
                           (body, [{k: v for k, v in r.items() if k != 'relaxation'} for r in rows])):
            with self.assertRaises((SystemExit, ValueError)):
                verify.analyse(dict(self.bodies, in_worker=(bad, names, name)), self.target)


if __name__ == '__main__':
    unittest.main()
