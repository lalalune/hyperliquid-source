"""Catalogue inputs must not carry ambiguous duplicate JSON keys.

make catalogue-check regenerates the published progress tables from
research/components.json and research/progress.json. Plain json.loads
keeps only the last spelling of a repeated key, so a duplicated
"baseline" or "gates" record silently decides the published numbers
while the check still passes; every other provenance loader in tools/
already rejects duplicate keys.
"""
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import catalogue


def write_root(base, components_text, progress_text):
    root = Path(base)
    (root / 'research').mkdir(parents=True)
    (root / 'research/components.json').write_text(components_text)
    (root / 'research/progress.json').write_text(progress_text)
    return root


VALID_COMPONENTS = json.dumps(
    {'components': [], 'known_first_party_crates': []})
VALID_PROGRESS = json.dumps({
    'baseline': 'node115',
    'gates': {'mapped': {}, 'built': {}, 'behavior': {}, 'identity': {}},
    'components': {},
})


class CatalogueDuplicateKeyTests(unittest.TestCase):
    def test_duplicate_key_in_components_rejected(self):
        with tempfile.TemporaryDirectory() as base:
            root = write_root(
                base,
                '{"components": [{"id": "ghost"}], "components": [],'
                ' "known_first_party_crates": []}',
                VALID_PROGRESS)
            with self.assertRaisesRegex(ValueError, 'Duplicate key'):
                catalogue.generate(root)

    def test_duplicate_key_in_progress_rejected(self):
        with tempfile.TemporaryDirectory() as base:
            root = write_root(
                base, VALID_COMPONENTS,
                '{"baseline": "node94", "baseline": "node115",'
                ' "gates": {"mapped": {}, "built": {}, "behavior": {},'
                ' "identity": {}}, "components": {}}')
            with self.assertRaisesRegex(ValueError, 'Duplicate key'):
                catalogue.generate(root)


if __name__ == '__main__':
    unittest.main()
