import importlib.util
import json
from pathlib import Path
import unittest
ROOT=Path(__file__).resolve().parents[1]
PACKET=ROOT/'research/work-items/RE-001-i3906-b-node-ip-launch'
spec=importlib.util.spec_from_file_location('node_ip_launch',PACKET/'verify.py')
proof=importlib.util.module_from_spec(spec);spec.loader.exec_module(proof)

class NodeIpLaunch(unittest.TestCase):
    @classmethod
    def setUpClass(cls):cls.image=(ROOT/'artifacts/node/115/hl-node').read_bytes()
    def mutate(self,address):
        b=bytearray(self.image)
        s=next(s for s in proof.sections(b) if s['address']<=address<s['address']+s['size'])
        b[address-s['address']+s['offset']]^=1
        return b
    def test_static_closure(self):
        self.assertEqual(proof.replay(self.image),json.loads((PACKET/'records.json').read_text()))
    def test_task_literal_corruption(self):
        with self.assertRaisesRegex(ValueError,'task name'):proof.analyze(self.mutate(0x93b78b))
    def test_size_corruption(self):
        with self.assertRaisesRegex(ValueError,'future layout'):proof.analyze(self.mutate(0x64b8fa8))
    def test_call_redirect(self):
        with self.assertRaisesRegex(ValueError,'direct call'):proof.analyze(self.mutate(0x5a7e472))
    def test_capture_offset_corruption(self):
        with self.assertRaisesRegex(ValueError,'instruction witness'):proof.analyze(self.mutate(0x5a7e36f))
    def test_wrong_digest(self):
        with self.assertRaisesRegex(ValueError,'target digest'):proof.replay(self.mutate(0x93b78b))
