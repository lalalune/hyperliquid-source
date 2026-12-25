"""Build one RE-001-node115-unit-sweep recipe (harness directory and codegen units) with that packet own objects()
function and copy the codegen objects into OUT.

  python3 sweep_objects.py W OUT HARNESS UNITS
"""
import importlib.util, shutil, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location("unit_sweep_check", ROOT / "research/work-items/RE-001-node115-unit-sweep/check.py")
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)

work, out, manifest, units = Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve(), sys.argv[3], sys.argv[4]
out.mkdir(parents=True, exist_ok=True)
paths = check.objects(work, manifest, units)
for path in paths:
    shutil.copy(path, out / path.name)
print("sweep_objects: %d objects" % len(paths))
