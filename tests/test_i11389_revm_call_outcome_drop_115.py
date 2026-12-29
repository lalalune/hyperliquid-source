"""Offline recheck and corruption controls for RE-002-i11389-revm-call-outcome-drop."""
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-002-i11389-revm-call-outcome-drop'
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402
import verify_packets  # noqa: E402


class CallOutcomeDropTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location('call_outcome_drop_census', PACKET / 'census.py')
        cls.census = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.census)
        cls.doc = json.loads((PACKET / 'census.json').read_text())
        cls.bodies = (PACKET / 'bodies.bin').read_bytes()

    def test_records_and_manifest(self):
        self.census.verify()
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i11389-revm-call-outcome-drop/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'census.json', 'census.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'insn_diff.py', 'licenses.json', 'offline.log'])
        for digest, rel in verify_packets.parse_manifest(PACKET / 'MANIFEST.sha256'):
            self.assertEqual(self.census.sha((PACKET / rel).read_bytes()), digest, rel)

    def test_library_callees_agree(self):
        rows = [c for r in self.doc['records'] for c in r['calls']]
        self.assertEqual([c for c in rows if c['body'] == 'different bytes'], [])
        self.assertEqual(sorted(c['destination'] for c in rows if c['body'].startswith('equal')),
                         [0x3D8E8D0, 0x4357180])

    def test_label_and_dependency(self):
        delta = self.census.build_delta(self.doc['records'], 'x', 'y')
        self.assertEqual([(w['start'], w['end']) for w in delta['windows']], [(0x4357A90, 0x4357B90)])
        w = delta['windows'][0]
        self.assertEqual((w['component'], w['dependency'], w['dependency_identity']),
                         ('evm', 'vendored-crates', 'vendored-crates:revm-interpreter'))
        self.assertTrue(w['label'].startswith('core::ptr::drop_in_place::<revm_interpreter::interpreter_action::'
                                              'call_outcome::CallOutcome>'))

    def test_changed_code_is_rejected(self):
        node = self.census.Node()
        r = self.doc['records'][0]
        body = bytearray(self.bodies[r['source_offset']:r['source_offset'] + r['bytes']])
        target = node.code(r['start'], r['end'])
        self.assertTrue(byte_progress.compare(bytes(body), target, r['relocations'])['relocation_qualified'])
        covered = {i for x in r['relocations'] for i in range(x['offset'] - 4, x['offset'] + 4)}
        body[next(i for i in range(len(body)) if i not in covered)] ^= 1
        self.assertFalse(byte_progress.compare(bytes(body), target, r['relocations'])['relocation_qualified'])
        with self.assertRaises(ValueError):
            byte_progress.compare(bytes(body[:-1]), target, r['relocations'])


if __name__ == '__main__':
    unittest.main()
