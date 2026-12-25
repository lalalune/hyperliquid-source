"""RE-001-i3914-l1-shared-data-objects: the tests of the rerun packet, applied to the objects that l1-shared code reads."""
import importlib.util
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('i3914_data_objects_checks', HERE / 'test_node115_data_objects_rerun.py')
checks = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checks)
checks.PACKET = HERE.parent / 'research/work-items/RE-001-i3914-l1-shared-data-objects'
checks.TAIL = '-i3914-data-objects.json'


class L1SharedDataObjects(checks.DataObjectsRerun):
    pass

