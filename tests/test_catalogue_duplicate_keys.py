"""Duplicate JSON keys in catalogue inputs must fail closed instead of last-wins."""
import errno
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import catalogue

NODE115_PATH = 'artifacts/node/115/hl-node'
NODE115_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'


def _link_or_copy(src, dst):
    dst.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.link(src, dst)
    except OSError as error:
        if error.errno != errno.EXDEV:
            raise
        shutil.copyfile(src, dst)


def _stage_minimal_root(folder):
    """Stage a minimal valid #115 catalogue tree using the authenticated node #115 binary."""
    root = Path(folder)
    (root / 'src').mkdir()
    (root / 'research/work-items').mkdir(parents=True)
    for rel in (
        'README.md',
        'provenance/artifacts.json',
        'research/components.json',
        'research/progress.json',
        'research/imported/hl-node-115.inventory.json',
        catalogue.SCORECARD,
    ):
        dest = root / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes((ROOT / rel).read_bytes())
    shutil.copytree(ROOT / 'research/questions', root / 'research/questions')
    progress = json.loads((ROOT / 'research/progress.json').read_text(encoding='utf-8'))
    for row in progress['components'].values():
        for ev in row.get('evidence', []):
            dest = root / ev
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes((ROOT / ev).read_bytes())
    _link_or_copy(ROOT / NODE115_PATH, root / NODE115_PATH)
    minimal_registry = {
        'schema_version': 1,
        'targets': {'node115': {'path': NODE115_PATH, 'sha256': NODE115_SHA256}},
        'evidence_sha256': {},
        'windows': [],
    }
    (root / 'research/byte-windows.json').write_text(
        json.dumps(minimal_registry), encoding='utf-8'
    )
    return root


class CatalogueDuplicateKeyTests(unittest.TestCase):
    def test_unique_object_accepts_clean_nested_and_sibling_keys(self):
        payload = '{"a": 1, "b": {"x": 2, "y": [{"x": 3}, {"x": 4}]}}'
        parsed = json.loads(payload, object_pairs_hook=catalogue._unique_object)
        self.assertEqual(parsed, {'a': 1, 'b': {'x': 2, 'y': [{'x': 3}, {'x': 4}]}})

    def test_unique_object_rejects_top_level_and_nested_duplicates(self):
        for payload, key in (
            ('{"baseline": "node94", "baseline": "node115"}', 'baseline'),
            ('{"outer": {"mapped": true, "mapped": false}}', 'mapped'),
            ('{"items": [{"id": "a", "id": "b"}]}', 'id'),
        ):
            with self.subTest(payload=payload):
                with self.assertRaisesRegex(ValueError, f'Duplicate key in catalogue input: {key}'):
                    json.loads(payload, object_pairs_hook=catalogue._unique_object)

    def test_committed_catalogue_inputs_have_no_duplicate_keys(self):
        for rel in (
            'research/components.json',
            'research/progress.json',
            'research/imported/hl-node-115.inventory.json',
        ):
            with self.subTest(path=rel):
                data = catalogue._load_json(ROOT / rel)
                self.assertIsInstance(data, dict)

    def test_generate_succeeds_on_clean_staged_inputs(self):
        with tempfile.TemporaryDirectory() as folder:
            root = _stage_minimal_root(folder)
            generated = catalogue.generate(root)
            self.assertIn('research/catalogue/components.json', generated)
            self.assertIn('docs/PROGRESS.md', generated)
            self.assertIn('README.md', generated)
            seed = json.loads(generated['research/catalogue/seed-candidates.json'])
            self.assertEqual(seed['binary_sha256'], NODE115_SHA256)

    def test_components_duplicate_top_level_key_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            root = _stage_minimal_root(folder)
            raw = (root / 'research/components.json').read_text(encoding='utf-8').strip()
            assert raw.startswith('{')
            corrupted = '{"components": [], ' + raw[1:]
            (root / 'research/components.json').write_text(corrupted, encoding='utf-8')
            with self.assertRaisesRegex(ValueError, 'Duplicate key in catalogue input: components'):
                catalogue.generate(root)

    def test_components_duplicate_nested_key_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            root = _stage_minimal_root(folder)
            raw = (root / 'research/components.json').read_text(encoding='utf-8')
            needle = '"artifact": "node115"'
            self.assertIn(needle, raw)
            corrupted = raw.replace(needle, '"artifact": "node94", "artifact": "node115"', 1)
            (root / 'research/components.json').write_text(corrupted, encoding='utf-8')
            with self.assertRaisesRegex(ValueError, 'Duplicate key in catalogue input: artifact'):
                catalogue.generate(root)

    def test_progress_duplicate_top_level_key_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            root = _stage_minimal_root(folder)
            raw = (root / 'research/progress.json').read_text(encoding='utf-8').strip()
            assert raw.startswith('{')
            corrupted = '{"baseline": "node94", ' + raw[1:]
            (root / 'research/progress.json').write_text(corrupted, encoding='utf-8')
            with self.assertRaisesRegex(ValueError, 'Duplicate key in catalogue input: baseline'):
                catalogue.generate(root)

    def test_progress_duplicate_nested_gate_key_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            root = _stage_minimal_root(folder)
            raw = (root / 'research/progress.json').read_text(encoding='utf-8')
            needle = '"identity": false'
            self.assertIn(needle, raw)
            corrupted = raw.replace(needle, '"identity": true, "identity": false', 1)
            (root / 'research/progress.json').write_text(corrupted, encoding='utf-8')
            with self.assertRaisesRegex(ValueError, 'Duplicate key in catalogue input: identity'):
                catalogue.generate(root)

    def test_inventory_duplicate_top_level_key_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            root = _stage_minimal_root(folder)
            raw = (root / 'research/imported/hl-node-115.inventory.json').read_text(encoding='utf-8').strip()
            assert raw.startswith('{')
            corrupted = '{"fde_count_eh_frame_hdr": 0, ' + raw[1:]
            (root / 'research/imported/hl-node-115.inventory.json').write_text(corrupted, encoding='utf-8')
            with self.assertRaisesRegex(ValueError, 'Duplicate key in catalogue input: fde_count_eh_frame_hdr'):
                catalogue.generate(root)

    def test_inventory_duplicate_nested_key_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            root = _stage_minimal_root(folder)
            inv_path = root / 'research/imported/hl-node-115.inventory.json'
            inv = json.loads(inv_path.read_text(encoding='utf-8'))
            first_crate = next(iter(inv['first_party_files']))
            raw = inv_path.read_text(encoding='utf-8')
            needle = f'"{first_crate}": ['
            self.assertIn(needle, raw)
            corrupted = raw.replace(needle, f'"{first_crate}": [], {needle}', 1)
            inv_path.write_text(corrupted, encoding='utf-8')
            with self.assertRaisesRegex(ValueError, f'Duplicate key in catalogue input: {first_crate}'):
                catalogue.generate(root)


class CatalogueNonFiniteJsonTests(unittest.TestCase):
    def test_load_json_refuses_non_finite_numbers(self):
        for payload in ('{"x": NaN}', '{"x": Infinity}', '{"x": -Infinity}',
                        '{"x": 1e999}', '{"x": -1e999}',
                        '{"components": [{"id": "a", "weight": NaN}]}'):
            with self.subTest(payload=payload), \
                    tempfile.TemporaryDirectory() as folder:
                path = Path(folder) / 'input.json'
                path.write_text(payload, encoding='utf-8')
                with self.assertRaisesRegex(
                        ValueError, 'Non-finite number in catalogue input'):
                    catalogue._load_json(path)

    def test_load_json_accepts_finite_numbers(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'input.json'
            path.write_text('{"x": 1.5, "y": -2e3, "z": 3}', encoding='utf-8')
            self.assertEqual(catalogue._load_json(path),
                             {'x': 1.5, 'y': -2000.0, 'z': 3})


if __name__ == '__main__':
    unittest.main()
