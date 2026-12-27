"""Replay and controls for RE-001-node115-state-load-result-drop."""
import hashlib
import re
import struct
import unittest
from pathlib import Path

from test_alt_state_decoders_115 import Packet

ROOT = Path(__file__).resolve().parents[1]


class StateResultDrop(Packet, unittest.TestCase):
    packet = ROOT / 'research/work-items/RE-001-node115-state-load-result-drop'

    def test_manifest_and_safe_source(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-state-load-result-drop/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'census.json', 'compare.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/rust-toolchain.toml', 'harness/src/bin/state_drop_bin.rs', 'harness/src/l1_map.rs', 'harness/src/lib.rs', 'plan.json'])
        # One crate at harness/, not a workspace of crates; it hands an allocator to the final link.
        for line in (self.packet / 'MANIFEST.sha256').read_text().splitlines():
            digest, rel = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((self.packet / rel).read_bytes()).hexdigest(), digest, rel)
        for path in (self.packet / 'harness/src').rglob('*.rs'):
            self.assertIsNone(re.search(r'\b(global_asm|asm|include_bytes|naked)\b', path.read_text()), path.name)

    def test_first_party_rows_name_their_record(self):
        # Stand-in types only fix layouts, so no row may claim a domain component.
        self.assertEqual({(w['component'], w['dependency']) for w in self.doc['windows']}, {('foundation', 'rust-core')})

    def test_two_copies_of_one_body(self):
        self.assertEqual([w['start'] for w in self.doc['windows']], [0x2df1e80, 0x5a48ab0])
        self.assertEqual(len({w['body_sha256'] for w in self.doc['windows']}), 1)

    def test_field_offsets_are_operands_of_the_node(self):
        # Each asserted offset is the displacement of a `lea rdi, [rbx + offset]` or a load from the boxed state.
        source = (self.packet / 'harness/src/lib.rs').read_text()
        offsets = [int(x, 16) for x in re.findall(r'\bf[0-9a-f]{4} (0x[0-9a-f]+)', source)]
        self.assertEqual(len(offsets), 29)
        target = self.mod.Target()
        for w in self.doc['windows']:
            body = target.read(w['start'], w['end'] - w['start'])
            for offset in offsets:
                self.assertTrue(any(struct.pack('<I', offset + d) in body for d in (0, 0x10)), hex(offset))


# The imported mixin must not run again from this module.
del Packet

if __name__ == '__main__':
    unittest.main()
