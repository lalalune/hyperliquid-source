"""Replay shared compiler records without touching the registered evidence."""
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress as bp


class SharedModelTests(unittest.TestCase):
    def test_reference_and_corruption(self):
        index = json.loads((ROOT / 'research/byte-windows.json').read_text())
        shard = json.loads((ROOT / 'research/byte-windows/dep-revm-lazy-opcodes.json').read_text())
        item = shard['windows'][0]
        ref = item['relocations']['path']
        source = item['source']['path']
        index.update(windows=[item], shards=[], evidence_sha256={
            source: index['evidence_sha256'][source], ref: index['evidence_sha256'][ref]})
        components = json.loads((ROOT / 'research/components.json').read_text())['components']
        with TemporaryDirectory(dir=ROOT / 'work') as folder:
            root = Path(folder)
            for name in [source, 'provenance/artifacts.json', *(v['path'] for v in index['targets'].values())]:
                (root / name).parent.mkdir(parents=True, exist_ok=True)
                os.link(ROOT / name, root / name)

            def replay(data):
                (root / ref).write_bytes(data)
                index['evidence_sha256'][ref] = bp.digest(data)
                (root / 'index.json').write_text(json.dumps(index))
                return bp.load_coverage(root, 'index.json', components)

            original = (ROOT / ref).read_bytes()
            self.assertEqual(len(replay(original)['windows']), 1)
            for field, value in [('model', -1), ('model', True), ('model', 1), ('model', 10000),
                                 ('target_sha256', ''), ('start', 0), ('relocations', []),
                                 ('offset', 1), ('length', 3), ('body_sha256', '')]:
                doc = json.loads(original)
                row = doc['records'][item['relocations']['pointer'][1]]
                model = doc['models'][row['model']]
                owner = row if field in row else model
                owner[field] = value
                with self.subTest(field=field, value=value), self.assertRaisesRegex(ValueError, '[Rr]elocation'):
                    replay(json.dumps(doc).encode())


if __name__ == '__main__':
    unittest.main()
