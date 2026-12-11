"""Component dependency records must not name themselves or repeat a dependency."""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import catalogue


def fixture(deps):
    components = [{
        'id': 'alpha', 'name': 'Alpha', 'scope': 'scope', 'artifact': 'node115',
        'first_task': 'task', 'depends_on': deps,
    }, {
        'id': 'beta', 'name': 'Beta', 'scope': 'scope', 'artifact': 'node115',
        'first_task': 'task', 'depends_on': [],
    }]
    row = {
        'gates': {'mapped': False, 'built': False, 'behavior': False, 'identity': False},
        'raw_equal_bodies': 0, 'normalized_only_bodies': 0,
        'total_function_windows': None, 'evidence': [],
    }
    progress = {
        'gates': {'mapped': {}, 'built': {}, 'behavior': {}, 'identity': {}},
        'components': {'alpha': dict(row), 'beta': dict(row)},
    }
    return components, progress


class DependencyGraphTests(unittest.TestCase):
    def test_self_and_duplicate_dependencies_are_rejected(self):
        for deps in (['alpha'], ['beta', 'beta']):
            components, progress = fixture(deps)
            with self.assertRaisesRegex(ValueError, 'Duplicate or self dependency'):
                catalogue.validate_progress(components, progress, ROOT)

    def test_ordinary_dependency_is_accepted(self):
        components, progress = fixture(['beta'])
        catalogue.validate_progress(components, progress, ROOT)

    def test_mutual_dependencies_are_rejected(self):
        components, progress = fixture(['beta'])
        components[1]['depends_on'] = ['alpha']
        with self.assertRaisesRegex(ValueError, 'Dependency cycle'):
            catalogue.validate_progress(components, progress, ROOT)

    def test_acceptance_gates_cannot_skip_ahead(self):
        for gates in (
            {'mapped': False, 'built': False, 'behavior': False, 'identity': True},
            {'mapped': True, 'built': False, 'behavior': True, 'identity': False},
        ):
            components, progress = fixture(['beta'])
            progress['components']['alpha'] = {
                **progress['components']['alpha'], 'gates': gates, 'evidence': ['README.md'],
            }
            with self.assertRaisesRegex(ValueError, 'Acceptance gates out of order'):
                catalogue.validate_progress(components, progress, ROOT)
        components, progress = fixture(['beta'])
        progress['components']['alpha'] = {
            **progress['components']['alpha'],
            'gates': {'mapped': True, 'built': True, 'behavior': False, 'identity': False},
            'evidence': ['README.md'],
        }
        catalogue.validate_progress(components, progress, ROOT)


if __name__ == '__main__':
    unittest.main()
