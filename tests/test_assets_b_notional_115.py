"""Uncredited notional control cases. Never execute the probe or node."""
import importlib.util
import json
from pathlib import Path
import unittest

PACKET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-004-i3908-b-notional'
SPEC = importlib.util.spec_from_file_location('notional_check', PACKET / 'verify.py')
check = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(check)


class UpperNotional(unittest.TestCase):
    def test_uncredited(self):
        check.verify()
        self.assertFalse(json.loads((PACKET / 'records.json').read_text())['credited'])

    def test_changed_literal(self):
        refs = json.loads((PACKET / 'records.json').read_text())['source_refs']
        refs['literals'][2]['value'] = '00' * 8
        with self.assertRaisesRegex(ValueError, 'literal differs'):
            check.measure((PACKET / 'body.bin').read_bytes(), (PACKET / 'cap.bin').read_bytes(), refs)

    def test_opcode_and_truncation(self):
        for path in ['body.bin', 'cap.bin']:
            body = (PACKET / path).read_bytes()
            changed = bytearray(body)
            changed[0] ^= 1
            with self.assertRaisesRegex(ValueError, 'non-relocation'):
                check.compare(changed, body, [])
            with self.assertRaisesRegex(ValueError, 'extent'):
                check.compare(body, body[:-1], [])

    def test_wrong_got_operand(self):
        refs = json.loads((PACKET / 'records.json').read_text())['source_refs']
        code = bytearray((PACKET / 'body.bin').read_bytes())
        code[120] ^= 8
        with self.assertRaisesRegex(ValueError, 'linked destination changed'):
            check.measure(code, (PACKET / 'cap.bin').read_bytes(), refs)
