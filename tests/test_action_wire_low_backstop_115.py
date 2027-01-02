"""Static controls for the lower-address #115 HIP-3 backstop mode visitors."""
import copy
import importlib.util
import json
from pathlib import Path
import struct
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-005-node115-wire-low-backstop'
SPEC = importlib.util.spec_from_file_location('wire_modes', PACKET / 'verify.py')
V = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(V)


class BackstopTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = V.V.Image(ROOT / 'artifacts/node/115/hl-node', True)
        cls.archive = (PACKET / 'rebuilt.bin').read_bytes()
        cls.record = json.loads((PACKET / 'records.json').read_text(encoding='utf-8'))

    def test_exact_fdes(self):
        V.replay(self.node, self.archive, self.record)
        self.assertEqual([x['comparison']['equal_non_relocation_bytes']
                          for x in self.record['visitors']], [298, 451])

    def test_withdrawn_gov_choice_targets(self):
        for addr, old in [(0x2b959b0, 0x1fa4a20), (0x2b95cd0, 0x1fa9ba0)]:
            code = bytearray(self.node.body(addr))
            offset = V.CASES[addr][2]['seed'][0]
            struct.pack_into('<i', code, offset, old - (addr + offset + 4))
            with self.assertRaisesRegex(ValueError, 'wrong #115 destination'):
                V.destinations(self.node, addr, code, addr, True)

    def test_wrong_kind_and_table(self):
        for key in ('relocations', 'jump_offsets'):
            doc = copy.deepcopy(self.record)
            values = doc['visitors'][0][key]
            if key == 'relocations':
                values[0]['kind'] = 2
            else:
                values[0] += 1
            with self.assertRaises(ValueError):
                V.replay(self.node, self.archive, doc)

    def test_variant_alias(self):
        # Swap the final d for e without changing a single code byte.
        node = copy.copy(self.node)
        node.relative = self.node.relative.copy()
        node.relative[V.TABLE+32] = node.relative[V.TABLE]
        with self.assertRaisesRegex(ValueError, 'variant name'):
            V.replay(node, self.archive, self.record)

    def test_unit_vtable(self):
        node = copy.copy(self.node)
        node.relative = self.node.relative.copy()
        node.relative[V.VTABLE+24] = V.DROP
        with self.assertRaisesRegex(ValueError, 'formatter extent'):
            V.replay(node, self.archive, self.record)
