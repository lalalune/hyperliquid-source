"""Classify the #115 FDEs that still reference rustc 1.95.0 library panic Locations.

An FDE is in scope when its code takes the address (RIP-relative) of a core::panic::Location
whose file is /rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/..., and no node115
window covers it: not research/byte-windows.json, not sibling-claims.json (origin/develop),
not this packet's census.json. Each is put in the first class that applies:

1. first-party-or-crate-location: it also takes the address of a Location whose file is not
   under /rustc/ or std's vendored /rust/deps/ (first-party or crates.io source inlined into
   the same function);
2. calls-non-sysroot: it directly calls (E8 rel32) the start of a window that is first-party
   (no dependency field) or whose dependency is not rust-core/rust-alloc/rust-std/rust-panic/
   compiler-builtins/native-libraries (sibling-claims.json carries develop's dependencies);
3. once-or-thread-local-closure: its library Locations include sync/once.rs,
   sys/sync/once/futex.rs, sync/once_lock.rs or thread/local.rs, so it is the body of a
   Once/OnceLock/LazyLock/LocalKey closure. RE-002-node115-sysroot-residual-census
   reproduces the ones whose initializer is reached through a fn pointer (LazyLock's default
   F = fn() -> T); the ones left inline a caller-supplied closure or a thread_local! __init;
4. sysroot-generic: the rest, grouped by library file family and whether it calls an FDE
   that no window covers. They are generic instantiations (BTree, sort, iterator adapters)
   that no std-only harness of RE-002-node115-sysroot-residual-census reproduces. That
   packet's per-FDE evidence says most depend on first-party types or closures (layout,
   niches, Eq/Ord, Drop, comparators); this class is the upper bound, not a proof.

Usage (repository root):
  python3 research/work-items/RE-002-node115-btree-layout-census/residual.py          # writes residual.json
  python3 research/work-items/RE-002-node115-btree-layout-census/residual.py --check
"""
import bisect
import importlib.util
import json
import re
import struct
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location(
    'sysid', ROOT / 'research/work-items/RE-002-node115-rust-sysroot-identity/verify.py')
V = importlib.util.module_from_spec(spec)
spec.loader.exec_module(V)

RUSTC = b'/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/'
STD_DEPS = b'/rust/deps/'
SYSROOT_DEPS = {'rust-core', 'rust-alloc', 'rust-std', 'rust-panic', 'compiler-builtins', 'native-libraries'}
CLOSURE_FILES = ('sync/once.rs', 'sys/sync/once/futex.rs', 'sync/once_lock.rs', 'thread/local.rs')


def sections(data):
    shoff, = struct.unpack_from('<Q', data, 0x28)
    count, shstrndx = struct.unpack_from('<HH', data, 0x3c)
    first = struct.unpack_from('<IIQQQQIIQQ', data, shoff)
    count = count or first[5]
    shstrndx = first[6] if shstrndx == 0xffff else shstrndx
    rows = [struct.unpack_from('<IIQQQQIIQQ', data, shoff + 64 * i) for i in range(count)]
    names = rows[shstrndx][4]
    return {data[names + r[0]:data.index(b'\0', names + r[0])].decode(): r for r in rows}


def locations(data, node):
    """Every Location in #115: a RELATIVE pointer to a .rs path, its length, line and column."""
    sec = sections(data)
    ro, rela = sec['.rodata'], sec['.rela.dyn']
    out = {}
    for p in range(rela[4], rela[4] + rela[5], 24):
        off, info, add = struct.unpack_from('<QQq', data, p)
        if info & 0xffffffff != 8 or not ro[3] <= add < ro[3] + ro[5]:
            continue
        hdr = node.read(off + 8, 16)
        if hdr is None:
            continue
        length, line, col = struct.unpack('<QII', hdr)
        if not 3 < length < 400 or not 0 < line < 200000 or col > 2000:
            continue
        path = node.read(add, length)
        if path is None or not path.endswith(b'.rs'):
            continue
        out[off] = (path, line, col)
    return out


def run():
    data = (ROOT / V.TARGET).read_bytes()
    node = V.Node(data)
    locs = locations(data, node)
    windows = [w for w in json.loads((ROOT / 'research/byte-windows.json').read_text())['windows']
               if w['target'] == 'node115']
    windows += [w for w in json.loads((HERE / 'sibling-claims.json').read_text())['windows']
                if w['target'] == 'node115']
    census = json.loads((HERE / 'census.json').read_text())
    windows += [{'start': r['start'], 'end': r['end'], 'dependency': r['dependency']} for r in census['records']]
    iv = sorted((w['start'], w['end'], w.get('dependency', '')) for w in windows)
    starts = [a for a, _, _ in iv]

    def window_at(va):
        i = bisect.bisect_right(starts, va) - 1
        return iv[i] if i >= 0 and iv[i][0] <= va < iv[i][1] else None

    def overlaps(va, end):
        i = bisect.bisect_right(starts, va) - 1
        if i >= 0 and iv[i][1] > va:
            return True
        j = bisect.bisect_left(starts, va)
        return j < len(starts) and starts[j] < end

    classes, by_bytes, groups, group_bytes = Counter(), Counter(), Counter(), Counter()
    scanned = 0
    for va in sorted(node.fde_at):
        end = node.fde_at[va]['end']
        if overlaps(va, end):
            continue
        body = node.read(va, end - va)
        if body is None:
            continue
        lib, other, calls_fp, calls_unknown = set(), False, False, False
        for i in range(1, len(body) - 3):
            tgt = va + i + 4 + struct.unpack_from('<i', body, i)[0]
            if body[i - 1] & 0xc7 == 0x05 and tgt in locs:
                path = locs[tgt][0]
                if path.startswith(RUSTC):
                    lib.add(re.sub(r'^library/[a-z_]+/src/', '', path[len(RUSTC):].decode()))
                elif path.startswith(STD_DEPS):
                    pass  # std's own vendored dependencies (gimli, addr2line, ...): sysroot, not first-party
                else:
                    other = True
            if body[i - 1] == 0xe8 and tgt in node.fde_at:
                w = window_at(tgt)
                if w is None:
                    calls_unknown = True
                elif w[0] == tgt and w[2] not in SYSROOT_DEPS:
                    calls_fp = True
        if not lib:
            continue
        scanned += 1
        size = end - va
        if other:
            cls = 'first-party-or-crate-location'
        elif calls_fp:
            cls = 'calls-non-sysroot'
        elif any(f.endswith(CLOSURE_FILES) for f in lib):
            cls = 'once-or-thread-local-closure'
        else:
            cls = 'sysroot-generic'
            fam = ('collections/btree' if any('btree' in f for f in lib) else
                   'collections/vec_deque' if any('vec_deque' in f for f in lib) else ' + '.join(sorted(lib)))
            key = f"{fam} | {'calls-uncovered-fde' if calls_unknown else 'no-uncovered-calls'}"
            groups[key] += 1
            group_bytes[key] += size
        classes[cls] += 1
        by_bytes[cls] += size
    return {'schema_version': 1, 'task': 'RE-002', 'target': {'path': V.TARGET, 'sha256': V.TARGET_SHA256},
            'method': __doc__.split('\n\n')[1].replace('\n', ' '),
            'uncovered_library_location_fdes': scanned,
            'uncovered_library_location_bytes': sum(by_bytes.values()),
            'classes': {k: {'fdes': classes[k], 'bytes': by_bytes[k]} for k, _ in classes.most_common()},
            'sysroot_generic_groups': [{'group': k, 'fdes': v, 'bytes': group_bytes[k]}
                                       for k, v in groups.most_common()]}


def main():
    out = run()
    if sys.argv[1:] == ['--check']:
        if out != json.loads((HERE / 'residual.json').read_text()):
            raise SystemExit('residual.json differs from a fresh classification')
        print('residual reproduced')
        return
    (HERE / 'residual.json').write_text(json.dumps(out, indent=1, sort_keys=True) + '\n')
    print(json.dumps({k: out[k] for k in ('uncovered_library_location_fdes', 'uncovered_library_location_bytes',
                                          'classes')}, indent=1, sort_keys=True))
    for g in out['sysroot_generic_groups'][:12]:
        print(g)


if __name__ == '__main__':
    main()
