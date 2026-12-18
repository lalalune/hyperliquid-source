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
