"""RE-010 #3912. Check reader placement at node #115 instruction boundaries."""
from copy import deepcopy
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-010-i3912-buffered-reader-placement-115'


class BufferedReaderPlacement(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location('place_readers', PACKET / 'place.py')
        global proof
        proof = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(proof)
        cls.node = proof.close.Node()

    def test_registry_and_log(self):
        log = subprocess.check_output([sys.executable, '-B', str(PACKET / 'place.py')], cwd=ROOT)
        self.assertEqual(log, (PACKET / 'offline.log').read_bytes())

    def test_extent_and_operand_controls(self):
        for start, (_, _, packet, _) in proof.READERS.items():
            root = PACKET.parent / packet
            source = (root / 'bodies.bin').read_bytes()
            record, = json.loads((root / 'records.json').read_bytes())['records']
            placed, _ = proof.place(self.node, start, record, source)
            self.assertEqual(placed, (PACKET / f'{start:x}.bin').read_bytes())
            for problem in ('boundary', 'missing', 'shifted', 'destination', 'truncated', 'nonzero', 'fixed'):
                bad, code = deepcopy(record), bytearray(source)
                fields = bad['relocations']
                if problem == 'boundary':
                    bad['end'] += 1
                elif problem == 'missing':
                    fields.pop()
                elif problem == 'shifted':
                    fields[0]['offset'] += 1
                elif problem == 'destination':
                    if 'operands' in bad:
                        bad['operands'][0]['target'] = '0x3b2ce61'
                    else:
                        fields[0]['destination'] += 4
                elif problem == 'truncated':
                    code.pop()
                elif problem == 'nonzero':
                    code[fields[0]['offset']] = 1
                else:
                    code[0] ^= 1
                bad['source_body_sha256'] = proof.digest(code)
                with self.subTest(start=hex(start), problem=problem), self.assertRaises(ValueError):
                    proof.place(self.node, start, bad, code)
