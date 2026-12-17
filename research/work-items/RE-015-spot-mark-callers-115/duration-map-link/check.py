"""Verify the unmodified Rust map collector and its indirect sort call."""
from pathlib import Path
from hashlib import sha256
import sys

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent / 'duration-drift-link'))
from placement import prove, verify_calls, decode, validate, show

assert __debug__
tree = 0x387e760
caller = decode(0x3cc83c0)
validate(caller, tree, [0x19f])
show([i for i in caller if 0x3cc8516 <= i.address <= 0x3cc855f])
verify_calls({0x64df480: 0x6355830, 0x64df4a0: 0x635de30, 0x64df490: 0x141e251,
              0x64df498: 0x141e264, 0x64e9240: 0x36f0d60})
for name in ('duration-collector/collector.rs', 'duration-drift-link/placement.py'):
    print(name, sha256((here.parent / name).read_bytes()).hexdigest())
sort_symbol = '_ZN4core5slice4sort6stable14driftsort_main17hf843fb8250371d61E'
release = ('sdallocx-', 0x64df4a0)
prove(here.parent / 'duration-btree-collector/map.rs', 16, 'BTreeMap', tree,
      [('SpecFromIterNested', 0x3dcbe40), ('malloc-', 0x64df480), ('bulk_push', 0x353a200),
       release, ('insertion_sort_shift_left', 0x4370010), ('handle_alloc_error', 0x64df490),
       (sort_symbol, 0x64e9240), release, ('_Unwind_Resume-', 0x63f0a50)])
error = ('handle_error', 0x64df498)
resume = ('_Unwind_Resume-', 0x63f0a50)
prove(here.parent / 'duration-btree-collector/map.rs', 16, sort_symbol, 0x36f0d60,
      [error, ('malloc-', 0x64df480), ('5drift4sort17', 0x3deffc0), release,
       error, resume, release, resume])
