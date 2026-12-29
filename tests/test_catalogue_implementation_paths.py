"""implementation_paths must be a list of distinct non-empty path strings.

validate_progress shape-checks the other rendered component fields, but
implementation_paths was never checked even though the catalogue counts it
with len() and joins it verbatim into docs/COMPONENTS.md: a bare string
counted one "path" per character, a mapping counted its keys, and a path
repeated within one component inflated the published implementation-path
count. Sharing a path across components is legitimate (the registry
registers the alt-chain crates under several components) and stays allowed.
"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import catalogue


def fixture():
    components = [{
        'id': 'alpha', 'name': 'Alpha', 'scope': 'scope', 'artifact': 'node115',
        'first_task': 'task', 'depends_on': [],
        'implementation_paths': ['src/shared', 'src/alpha'],
    }, {
        'id': 'beta', 'name': 'Beta', 'scope': 'scope', 'artifact': 'node115',
        'first_task': 'task', 'depends_on': [],
        'implementation_paths': ['src/shared'],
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


class ImplementationPathsTests(unittest.TestCase):
    def test_list_and_cross_component_sharing_are_accepted(self):
        components, progress = fixture()
        catalogue.validate_progress(components, progress, ROOT)

    def test_absent_paths_are_accepted(self):
        components, progress = fixture()
        del components[0]['implementation_paths']
        catalogue.validate_progress(components, progress, ROOT)

    def test_malformed_paths_are_rejected(self):
        for value in ('src/node115-base', {'src/x': 1}, ['src/x', 'src/x'],
                      [123], [''], [None], 7):
            components, progress = fixture()
            components[0]['implementation_paths'] = value
            with self.assertRaisesRegex(ValueError, 'Invalid component record'):
                catalogue.validate_progress(components, progress, ROOT)


if __name__ == '__main__':
    unittest.main()
