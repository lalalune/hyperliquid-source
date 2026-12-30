"""Match rustc 1.95.0 slice-sort and VecDeque instantiations over std types to uncovered #115 FDEs.

The harness (gen_harness.py, harness/) pins core/alloc slice sorts ([T]::sort,
[T]::sort_unstable, comparing with T::lt) for 187 std element types (integers, tuples,
arrays, String, Vec, Option) and VecDeque insert/swap/eq/extend for std arrays of every
size 1..256 and multiples of 8 to 1024 at each alignment. Only std types are used, so
every instantiated body is sysroot code. It is built with the node profile (rustc 1.95.0,
opt-level 3, overflow-checks, lto = "thin", tikv-jemallocator 0.6.0, -C save-temps).

Matching, gating and recording reuse RE-002-node115-btree-layout-census/census.py
unchanged:
- relocation-qualified masked equality;
- link resolution in #115 with no contradiction and no differing callee;
- at least one positively verified reference;
- rustc library panic Locations only;
- one distinct body per FDE;
- the jemalloc external gate.

Usage (repository root):
  python3 research/work-items/RE-002-node115-sysroot-generics-census/census.py <deps-dir> [<sibling-claims.json>]
  python3 research/work-items/RE-002-node115-sysroot-generics-census/census.py --check <deps-dir> [...]
"""
import importlib.util
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / 'RE-002-node115-btree-layout-census'
spec = importlib.util.spec_from_file_location('btl_census', BASE / 'census.py')
C = importlib.util.module_from_spec(spec)
spec.loader.exec_module(C)

C.LIB_CRATE = 'hl_sg_lib'
C.HARNESS_CRATES = ('hl_sg_lib', 'hl_sg_bin')
C.PREFIX = 'node115-sg-'
C.FAMILIES = ('core::slice::sort', 'alloc::slice', 'alloc::collections::vec_deque')
C.DEPENDENCY = {'core::slice::sort': 'rust-core', 'alloc::slice': 'rust-alloc',
                'alloc::collections::vec_deque': 'rust-alloc'}


def run(deps, extra):
    out, blob = C.run(deps, extra)
    out['method'] = ' '.join(__doc__.split('\n\n')[1:3]).replace('\n', ' ')
    out['toolchain']['profile'] = ('opt-level=3, overflow-checks=true, lto="thin", tikv-jemallocator =0.6.0 '
                                   'global allocator, codegen-units default, -C save-temps')
    return out, blob


def main():
    if sys.argv[1] == '--check':
        out, blob = run(sys.argv[2], sys.argv[3:])
        saved = json.loads((HERE / 'census.json').read_text(encoding="utf-8"))
        if json.loads(json.dumps(out)) != saved or (HERE / 'bodies.bin').read_bytes() != blob:
            raise SystemExit('census differs from a fresh match')
        print('census reproduced')
        return
    out, blob = run(sys.argv[1], sys.argv[2:])
    (HERE / 'bodies.bin').write_bytes(blob)
    (HERE / 'census.json').write_text(json.dumps(out, indent=1) + '\n', encoding="utf-8")
    print(json.dumps(out['summary'], indent=1))


if __name__ == '__main__':
    main()
