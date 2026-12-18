import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-004-i3908-b-name-amount'
spec = importlib.util.spec_from_file_location('name_amount_evidence', PACKET / 'verify.py')
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)

class NameAmount115(unittest.TestCase):
    def test_replay(self):
        self.assertEqual(v.collect(), json.loads((PACKET / 'records.json').read_text()))

    def test_every_instruction_byte_and_truncation(self):
        data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        body = v.read(data, v.START, v.END - v.START)
        expected = v.digest(body)
        for index in range(len(body)):
            corrupt = bytearray(body)
            corrupt[index] ^= 1
            with self.assertRaises(ValueError):
                v.validate_body(corrupt, expected)
        with self.assertRaises(ValueError):
            v.validate_body(body[:-1], expected)

    def test_zero_and_name_branch_evidence(self):
        records = json.loads((PACKET / 'records.json').read_text())
        instructions = {int(i['va'], 16): i for i in records['instructions']}
        self.assertEqual(instructions[0x54e5e49]['operands'], 'dword ptr [rax], 0x45505948')
        for va in [0x54e5dc2, 0x54e5e25, 0x54e5e86]:
            self.assertEqual(instructions[va]['mnemonic'], 'test')
            self.assertEqual(instructions[va]['operands'], 'rax, rax')
        self.assertFalse(records['registered'])
        self.assertFalse(records['twin_credit'])

if __name__ == '__main__':
    unittest.main()
