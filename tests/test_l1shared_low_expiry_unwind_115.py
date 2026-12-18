"""Target-grounded negative controls for the unmatched #115 expiry sweep."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-node115-l1shared-low-expiry-unwind'
spec = importlib.util.spec_from_file_location('expiry_unwind', PACKET / 'verify.py')
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)

class ExpiryUnwindTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = json.loads((PACKET / 'records.json').read_text())
        cls.target = v.u.Image(v.u.TARGET)

    def test_target_and_source_pins(self):
        self.assertEqual(v.digest(self.target.data), v.SHA)
        self.assertEqual(v.u.record(self.target,v.START,v.SIZE),self.r['comparison']['target'])
        self.assertEqual(v.lsda_raw(self.target,v.START),self.r['comparison']['target_lsda_hex'])
        for path, sha in self.r['source_hashes'].items():
            self.assertEqual(v.digest((ROOT / path).read_bytes()),sha)
        self.assertFalse(self.r['eligible_for_registration'])

    def test_relinked_probe(self):
        v.check_replay(self.r)
        relink = copy.deepcopy(self.r)
        fresh = relink['comparison']
        body = (v.PRIOR / 'body.bin').read_bytes()
        self.assertEqual(len(body), 804)
        fresh.update(compiled_hex=body.hex(), compiled_start=207600,
                     text_sha256='5c9baa778381bddb6657361703c8ee0d9118273b64574f3c794a407b05710369')
        v.check_replay(relink)
        for i in range(len(body)):
            bad = bytearray(body)
            bad[i] ^= 1
            with self.subTest(offset=i), self.assertRaises(ValueError):
                v.check_replay(dict(relink, comparison=dict(fresh, compiled_hex=bad.hex())))
        for key, bad in [('compiled_start', 207601), ('text_sha256', '0' * 64),
                         ('compiled_lsda_hex', fresh['target_lsda_hex']),
                         ('compiled', fresh['target']), ('register_swap_indexes', [])]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                v.check_replay(dict(relink, comparison={**fresh, key: bad}))

    def test_controls(self):
        self.assertEqual(v.controls(self.r['comparison']),170)
        r = copy.deepcopy(self.r['comparison'])
        r['compiled']['lsda'] = copy.deepcopy(r['target']['lsda'])
        with self.assertRaises(ValueError):
            v.validate(r)  # Do not silently erase the counterexample.

    def test_binary_lsda_corruption(self):
        target = copy.copy(self.target)
        at = target.at(target.fdes[v.START]['lsda'])
        raw = bytes.fromhex(self.r['comparison']['target_lsda_hex'])
        # ULEB128 394 is the length of the second protected range.
        offset = raw.index(bytes([0x8a,0x03]))
        data = bytearray(target.data)
        data[at + offset] ^= 1
        target.data = bytes(data)
        r = copy.deepcopy(self.r['comparison'])
        r['target'] = v.u.record(target,v.START,v.SIZE)
        with self.assertRaises(ValueError):
            v.validate(r)
