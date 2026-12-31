"""Timeout storage and typed helper comparison controls."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-008-i3926-timeout-store"
spec = importlib.util.spec_from_file_location("timeout_store_115", HERE / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


class TimeoutStore(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = v.u.load_target()
        cls.body = (HERE / 'object.bin').read_bytes()
        cls.raw = cls.target.body(v.START, 3394)
        cls.record = json.loads((HERE / 'records.json').read_text())
        cls.window, = json.loads((HERE / 'windows.json').read_text())['windows']

    def test_full_handler(self):
        v.verify(self.body, self.record, self.target, self.window)
        self.assertEqual(len(v.OPS) + len(v.EDGES), 41)

    def test_unsigned_guard(self):
        data = bytearray(self.raw)
        data[0x2e08d31 - v.START] ^= 8
        with self.assertRaises(ValueError):
            v.inspect_node(bytes(data))

    def test_wrong_cap(self):
        data = bytearray(self.raw)
        data[0x2e09125 - v.START] ^= 1
        with self.assertRaises(ValueError):
            v.inspect_node(bytes(data))

    def test_wrong_destination(self):
        data = bytearray(self.raw)
        data[0x2e097b3 - v.START] ^= 1
        with self.assertRaisesRegex(ValueError, 'call'):
            v.inspect_node(bytes(data))

    def test_helper_witness(self):
        for va in v.MATCHES:
            changed = copy.deepcopy(self.record)
            changed['helpers'][hex(va)]['different'] = 1
            with self.assertRaisesRegex(ValueError, 'helper'):
                v.verify(self.body, changed, self.target, self.window)

    def test_incorrect_role(self):
        changed = copy.deepcopy(self.record)
        changed['calls'][1][1] = 'check'
        with self.assertRaisesRegex(ValueError, 'call label'):
            v.verify(self.body, changed, self.target, self.window)

    def test_wrong_size(self):
        with self.assertRaisesRegex(ValueError, 'Rust body'):
            v.verify(self.body[:-1], self.record, self.target, self.window)

    def test_manifest(self):
        entries = (HERE / "MANIFEST.sha256").read_text().splitlines()
        expected = sorted(f'{v.digest(p.read_bytes())}  {p.name}' for p in HERE.iterdir()
                          if p.is_file() and p.name != 'MANIFEST.sha256')
        self.assertEqual(sorted(entries), expected)
