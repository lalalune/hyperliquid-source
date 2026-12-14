"""Component records must name their id, name, artifact and first task as text.

validate_progress already rejects a non-text scope or dependency list, but
a numeric name was accepted and rendered into the generated component map,
a numeric first task crashed rendering with TypeError, and an unhashable
id crashed the duplicate-id check. The catalogue is generated from these
records, so their shape is validated before any rendering.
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


class ComponentRecordShapeTests(unittest.TestCase):
    def test_text_record_is_accepted(self):
        components, progress = fixture()
        catalogue.validate_progress(components, progress, ROOT)

    def test_non_text_identity_fields_are_rejected(self):
        for key, value in (('name', 123), ('name', ''), ('first_task', 123),
                           ('artifact', 7), ('id', ['alpha']), ('id', 5)):
            components, progress = fixture()
            components[0][key] = value
            with self.assertRaisesRegex(ValueError, 'Invalid component record'):
                catalogue.validate_progress(components, progress, ROOT)


if __name__ == '__main__':
    unittest.main()
