import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-012-node115-node-runtime-expecting-placements'
sys.path.insert(0, str(ROOT / 'tools'))
from verify_packets import digest, parse_manifest, resolved  # noqa: E402

SPEC = importlib.util.spec_from_file_location('node_runtime_expecting_placements', PACKET / 'rebuild.py')
REBUILD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(REBUILD)


class NodeRuntimeExpectingPlacements(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.placed, cls.document = REBUILD.build()
        cls.elf = REBUILD.Elf((ROOT / REBUILD.TARGET).read_bytes())
        cls.registry = REBUILD.load_registry(ROOT)
        cls.registry = {**cls.registry, 'windows': REBUILD._restore(cls.registry['windows'])}  # owners as when built
        cls.windows = REBUILD.load_windows(cls.registry)
        cls.bodies = {w['start']: REBUILD.candidate(w)[0] for w in cls.windows}

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-node115-node-runtime-expecting-placements/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'placed.bin', 'rebuild.py', 'records.json'])
        for expected, relative in parse_manifest(PACKET / 'MANIFEST.sha256'):
            self.assertEqual(digest(resolved(ROOT, PACKET, relative)), expected)

    def test_rebuild_reproduces_committed_evidence(self):
        self.assertEqual((PACKET / 'placed.bin').read_bytes(), self.placed)
        self.assertEqual(json.loads((PACKET / 'records.json').read_bytes()), self.document)
        summary = self.document['summary']
        self.assertEqual((summary['placed_raw_equal'], summary['left_masked']), (26, 21))

    def test_independent_name_agrees_with_registered_label(self):
        for record in self.document['records']:
            self.assertIn(record['type'].rsplit(' ', 1)[1], record['registered_label'])

    def test_bodies_agree_with_the_label_based_packets(self):
        other = {}
        for name in ('expecting-refs', 'peer-relocations'):
            path = ROOT / f'research/work-items/RE-012-i3927-node-runtime-{name}/comparison.json'
            other.update({int(r['start_va'], 16): r for r in json.loads(path.read_bytes())['records']})
        for record in self.document['records']:
            self.assertEqual(other[int(record['start'], 16)]['placed_sha256'], record['linked_body_sha256'])

    def test_swapped_vtables_mispredict(self):
        # Two 30-byte descriptions: only the vtable/caller chain tells them apart.
        action, delay = 0x292cb50, 0x2c7d270
        relative = dict(self.elf.relative)
        try:
            for slot, addend in relative.items():
                self.elf.relative[slot] = {action: delay, delay: action}.get(addend, addend)
            rows = REBUILD.predict(self.elf, self.windows, self.bodies)
        finally:
            self.elf.relative = relative
        for start in (action, delay):
            wrong = REBUILD.place(self.bodies[start], start, rows[start]['destination'])
            self.assertNotEqual(wrong, self.elf.read(start, REBUILD.SIZE))

    def test_wrong_compiled_length_gives_no_prediction(self):
        start = 0x5616bf0
        bodies = dict(self.bodies)
        changed = bytearray(bodies[start])
        changed[REBUILD.LENGTH_IMM] += 1
        bodies[start] = bytes(changed)
        self.assertNotIn('destination', REBUILD.predict(self.elf, self.windows, bodies)[start])


if __name__ == '__main__':
    unittest.main()
