"""RE-002-node115-data-objects-host-builds: the tests of the rerun packet, applied to the objects of the host-target builds."""
import copy
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('data_objects_host_builds_checks', HERE / 'test_node115_data_objects_rerun.py')
checks = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checks)
checks.PACKET = HERE.parent / 'research/work-items/RE-002-node115-data-objects-host-builds'
checks.TAIL = '-data-objects-host-builds.json'


class DataObjectsHostBuilds(checks.DataObjectsRerun):
    def test_functions(self):
        self.assertEqual(self.verify.functions(self.node)[0], 2)

    def test_changed_function_is_refused(self):
        doc = json.loads((checks.PACKET / 'functions.json').read_text())
        for edit in (lambda f: f.update(end=f['end'] - 1), lambda f: f['relocations'].pop(), lambda f: f.update(start=f['start'] + 16)):
            changed = copy.deepcopy(doc)
            edit(changed['functions'][0])
            with self.assertRaises(SystemExit):
                self.verify.functions(self.node, changed)
