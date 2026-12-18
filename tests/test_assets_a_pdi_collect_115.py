"""The native PDI collector is a partial comparison, never an identity claim."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest
ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-004-i3908-a-pdi-collect'
spec = importlib.util.spec_from_file_location('pdi_collect', PACKET / 'verify.py')
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)
class PdiCollect(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data=(ROOT/'artifacts/node/115/hl-node').read_bytes()
        cls.body=(PACKET/'body.bin').read_bytes()
        cls.records=json.loads((PACKET/'records.json').read_text())
    def test_retained_partial(self):
        actual=v.inspect(self.data,self.body,self.records['source'])
        self.assertEqual(json.loads(json.dumps(actual)),self.records)
        self.assertFalse(actual['comparison']['relocation_qualified'])
    def test_wrong_target(self):
        with self.assertRaisesRegex(ValueError,'wrong target digest'):
            v.inspect(self.data[:-1],self.body,self.records['source'])
    def test_arithmetic_corruption(self):
        body=bytearray(self.body);body[0x91]^=1
        with self.assertRaisesRegex(ValueError,'arithmetic loop changed'):
            v.inspect(self.data,body,self.records['source'])
    def test_callee_substitution(self):
        meta=copy.deepcopy(self.records['source']);meta['symbols'][3]=meta['symbols'][5]
        with self.assertRaisesRegex(ValueError,'source reference'):
            v.inspect(self.data,self.body,meta)
