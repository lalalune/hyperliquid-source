"""Compiler-free target checks for the HIP-3 proxy ownership reconstruction."""
import copy
import importlib.util
import json
from pathlib import Path
import struct
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-005-node115-wire-low-proxy'
SPEC = importlib.util.spec_from_file_location('wire_proxy', PACKET / 'verify.py')
V = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(V)


class ProxyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = V.V.Image(ROOT / 'artifacts/node/115/hl-node', True)
        cls.archive = (PACKET / 'rebuilt.bin').read_bytes()
        cls.record = json.loads((PACKET / 'records.json').read_text(encoding='utf-8'))

    def test_four_callers_and_cleanup_paths(self):
        rows = V.measure(self.node, self.archive, self.record)
        self.assertEqual(self.record['windows'], rows)
        self.assertEqual(len(rows), 4)
        self.assertEqual(sum(r['comparison']['equal_non_relocation_bytes'] for r in rows), 712)
        self.assertEqual(self.record['required_list_size'], 185)

    def test_truncated_body_and_wrong_parent(self):
        for addr, (parent, table) in V.CASES.items():
            body = self.node.body(addr)
            with self.assertRaisesRegex(ValueError, 'extent'):
                V.inspect(self.node, addr, body[:-1], parent, table, V.GOT, V.SDALLOCX)
            other = next(p for p, _ in V.CASES.values() if p != parent)
            with self.assertRaisesRegex(ValueError, 'tail jump'):
                V.inspect(self.node, addr, body, other, table, V.GOT, V.SDALLOCX)

    def test_swapped_cancel_paths(self):
        for addr, (parent, table) in V.CASES.items():
            body = self.node.body(addr)
            entries = V.JUMPS.copy()
            entries[3], entries[4] = entries[4], entries[3]
            wrong = struct.pack('<6i', *(addr+d-table for d in entries))
            read = self.node.read

            def altered(section, va, count):
                return wrong if va == table else read(section, va, count)

            with patch.object(self.node, 'read', altered), self.assertRaisesRegex(ValueError, 'jump destinations'):
                V.inspect(self.node, addr, body, parent, table, V.GOT, V.SDALLOCX)

    def test_got_substitution(self):
        with patch.dict(self.node.relative, {V.GOT: V.SDALLOCX+1}):
            with self.assertRaisesRegex(ValueError, 'RELATIVE'):
                V.measure(self.node, self.archive, self.record)

    def test_changed_relocation(self):
        for i in range(3):
            doc = copy.deepcopy(self.record)
            doc['relocations'][i]['kind'] = 4
            with self.assertRaisesRegex(ValueError, 'kind'):
                V.measure(self.node, self.archive, doc)
