"""Registered implementation paths must be a duplicate-free list of paths.

validate_progress shape-checks the other rendered component fields, but
implementation_paths was never checked: a bare string was counted by its
character length and rendered character by character into COMPONENTS.md,
and the same path registered twice (within one component or across two)
inflated the published implementation-path count while the covered-area
count deduplicated it. The catalogue counts these paths, so their shape
is validated before any rendering.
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
        'implementation_paths': ['src/alpha', 'src/shared'],
    }, {
        'id': 'beta', 'name': 'Beta', 'scope': 'scope', 'artifact': 'node115',
        'first_task': 'task', 'depends_on': [],
        'implementation_paths': ['src/beta'],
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
    def test_registered_paths_are_accepted(self):
        components, progress = fixture()
        catalogue.validate_progress(components, progress, ROOT)
        del components[0]['implementation_paths']
        catalogue.validate_progress(components, progress, ROOT)

    def test_malformed_or_duplicate_paths_are_rejected(self):
        cases = (
            'src/alpha',                      # bare string, not a list
            ['src/alpha', 'src/alpha'],       # duplicate within a component
            [123],                            # non-text entry
            [''],                             # empty entry
        )
        for value in cases:
            components, progress = fixture()
            components[0]['implementation_paths'] = value
            with self.assertRaisesRegex(ValueError, 'implementation_paths'):
                catalogue.validate_progress(components, progress, ROOT)
        components, progress = fixture()
        components[1]['implementation_paths'] = ['src/shared']  # other component's path
        with self.assertRaisesRegex(ValueError, 'implementation_paths'):
            catalogue.validate_progress(components, progress, ROOT)


if __name__ == '__main__':
    unittest.main()
