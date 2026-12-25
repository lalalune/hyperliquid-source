"""RE-002-i11363-data-objects-harnesses-w2: tests of the rerun packet applied to Wave C harness & hl-node builds."""
import importlib.util
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("data_objects_harnesses_w2_checks", HERE / "test_node115_data_objects_rerun.py")
checks = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checks)
checks.PACKET = HERE.parent / "research/work-items/RE-002-i11363-data-objects-harnesses-w2"
checks.TAIL = "-data-objects-harnesses-w2.json"


class DataObjectsHarnessesW2(checks.DataObjectsRerun):
    pass
