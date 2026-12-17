"""RE-012 TCP write timeout controls for node #115."""
import json
from pathlib import Path
import runpy
import struct
import unittest

P = Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-i3911-b-raw-timeout'
V = runpy.run_path(str(P / 'verify.py'))


class RawTimeout(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.im, cls.ops, cls.addresses, cls.bodies = V['inspect'](V['NODE'])

    def seconds(self, addr):
        return struct.unpack('<d', self.im.read(addr, 8))[0]

    def test_records(self):
        new = json.loads((P / 'records.json').read_text())
        old = json.loads((P / 'prior.json').read_text())
        paths = V['check'](self.ops, *self.addresses, self.seconds)
        for doc in (old, new):
            self.assertEqual(doc['target_sha256'], V['support']['SHA'])
            self.assertEqual(doc['target'], dict(bodies=self.bodies, paths=paths))
            self.assertEqual(doc['credited_bytes'], 0)
            self.assertNotEqual(doc['rebuilt']['bodies'][0]['size'], self.bodies[0]['size'])
        self.assertEqual(old['rebuilt']['paths']['raw_payload'], 60)
        self.assertIsNone(new['rebuilt']['paths']['raw_payload'])
        self.assertEqual(new['rebuilt']['paths']['automatic_payload'], 60)
        self.assertEqual(old['rebuilt']['bodies'][0]['size'] - new['rebuilt']['bodies'][0]['size'], 17)

    def test_reject_inactive_store_and_wrong_calls(self):
        with self.assertRaisesRegex(ValueError, 'raw initialization'):
            V['check'](self.ops, *self.addresses, self.seconds, prior=True)
        for site, replacement in {
            0x5ab3409: 'jne 5ab354b',
            0x5ab347c: 'mov QWORD PTR [rbx+0x7c8],rdx',
            0x5ab34a9: 'call 5ab6ce0',
            0x5ab3556: 'movabs rsi,0x0',
            0x5ab358f: 'call 5ab5be0',
            0x5ab6d5e: 'call 5ab6ce0',
            0x5ab6a70: 'je 5ab6a7a',
        }.items():
            with self.subTest(site=hex(site)), self.assertRaises(ValueError):
                V['check']({**self.ops, site: replacement}, *self.addresses, self.seconds)

    def test_reject_inactive_value_as_default(self):
        with self.assertRaisesRegex(ValueError, 'default seconds'):
            V['check'](self.ops, *self.addresses, lambda _: 60.0)
