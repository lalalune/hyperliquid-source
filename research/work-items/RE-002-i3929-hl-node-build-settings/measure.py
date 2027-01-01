#!/usr/bin/env python3
"""Compare builds of src/hl-node that differ in one setting with node #115, function by function.

  measure.py --run LABEL=ELF [...]   measure unstripped builds and rewrite records.json
  measure.py --controls ELF          self-match and mutation controls of the thread-local rule
  measure.py                         replay the recorded first-party placements on #115 and print the table

The comparison is that of RE-002-i3929-linked-bodies-rerun (resolve.py) plus rules.py. No executable is run.
"""
import argparse
import collections
import importlib.util
import json
import multiprocessing
from pathlib import Path
import re
import struct
import sys

HERE = Path(__file__).resolve().parent


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


rr = load('rerun', HERE.parent / 'RE-002-i3929-linked-bodies-rerun/rerun.py')
tls = load('rules', HERE / 'rules.py')
JEMALLOC = (0x6349360, 0x63efd55)       # RE-002-node115-jemalloc-source-link

# __rust_alloc, __rust_dealloc and __rust_realloc of #115: size, then what shims() finds
SHIMS = {0x15cebb0: (39, (0, 4)), 0x15cebe0: (28, (0, 51)), 0x15cec00: (47, (0, 9))}
SHARED = {}


def location(lb, elf, va):
    """(file, line, column) when va holds a core::panic::Location, else None."""
    slots = lb.resolve.relocations(elf)
    if va not in slots or slots[va][1] is not None or lb.resolve.slots_in(elf, va, 24) != [va]:
        return None
    if elf.section_of(va + 23) != elf.section_of(va):
        return None
    size, line, column = struct.unpack('<QII', elf.bytes_at(va + 8, 16))
    if not 4 <= size < 300 or elf.section_of(slots[va][2]) != '.rodata':
        return None
    name = elf.bytes_at(slots[va][2], size)
    return (name.decode(), line, column) if name.endswith(b'.rs') and name.isascii() else None


def measure(lb, target, crates, windows, path):
    ours = lb.Elf(path)
    symbols = ours.symbols()
    first, direct, pairs, operand, thread, used = tls.match(lb, ours, target)
    groups, hits = {}, []
    places = collections.Counter()
    for a, size in sorted(ours.fdes.items()):
        kind = lb.origin(symbols.get(a), crates)
        row = groups.setdefault(kind, collections.Counter())
        row.update(functions=1, bytes=size)
        for label, found in (('equal', first), ('direct', direct), ('references', pairs)):
            if a in found:
                row.update({label: 1, label + '_bytes': size})
        if kind == 'own' and a in first:
            mask = operand[a] + [(at, None) for at, _ in thread[a]]
            hits.append({'symbol': re.sub(r'17h[0-9a-f]{16}E.*$', 'E', symbols[a]), 'size': size,
                         'targets': [hex(b) for b in sorted(first[a])][:8], 'target_count': len(first[a]),
                         'direct': [hex(b) for b in sorted(direct.get(a, ()))][:8],
                         'references': [hex(b) for b in sorted(pairs.get(a, ()))],
                         'fields': [at for at, _ in mask], 'body': lb.masked(ours.body(a), mask).hex()})
        for at, end in operand[a] if a in first else ():
            va = a + end + struct.unpack_from('<i', ours.body(a), at)[0]
            mine = location(lb, ours, va) if ours.section_of(va) in lb.resolve.DATA else None
            if mine:
                there = {location(lb, target, b + end + struct.unpack_from('<i', target.body(b), at)[0])
                         if target.section_of(b + end + struct.unpack_from('<i', target.body(b), at)[0]) in lb.resolve.DATA
                         else None for b in first[a]}
                places['all'] += 1
                places['same'] += mine in there
                places['same_line_and_column'] += any(x and x[1:] == mine[1:] for x in there)
    reach = {label: set().union(*found.values()) for label, found in (('equal', first), ('direct', direct), ('references', pairs))}
    return {'sha256': ours.sha256, 'text_bytes': ours.sections['.text'][2],
            'groups': {k: dict(v) for k, v in sorted(groups.items())},
            'windows': {f'{who}_{label}': len(found & windows[i]) for i, who in enumerate(('first_party', 'dependency'))
                        for label, found in reach.items()},
            'jemalloc': {label: sum(JEMALLOC[0] <= b < JEMALLOC[1] for b in found) for label, found in reach.items()},
            'locations': dict(places),
            'shims': {symbols[a]: uses for a, uses in shims(lb, ours, {
                a for a in ours.fdes if re.search(r'___rust_(alloc|dealloc|realloc)$', symbols.get(a, ''))}).items()},
            'thread_local': {'functions_with_fields': sum(map(bool, thread.values())),
                             'equal': sum(bool(thread[a]) for a in first), 'references': sum(bool(thread[a]) for a in pairs),
                             'objects': list(used.values())},
            'first_party': sorted(hits, key=lambda h: (-h['size'], h['symbol']))}


def measure_file(path):
    return measure(*(SHARED[k] for k in ('lb', 'target', 'crates', 'windows')), path)


def replay(lb, target, doc):
    count = 0
    for run in doc['runs'].values():
        own = run['groups']['own']
        if own['equal'] != len(run['first_party']) or any(
                own.get(k, 0) != sum(bool(h[k]) for h in run['first_party']) for k in ('direct', 'references')):
            raise ValueError('first-party totals differ from the rows')
        for hit in run['first_party']:
            for where in {*hit['targets'], *hit['direct'], *hit['references']}:
                start = int(where, 16)
                if target.fdes.get(start) != hit['size'] or \
                        lb.masked(target.body(start), [(at, None) for at in hit['fields']]).hex() != hit['body']:
                    raise ValueError(f'{where}: body differs')
                count += 1
    return count


def shims(lb, elf, starts):
    """{start: (direct calls and jumps, instructions that call through or load the function's .got slot)}, by a byte scan."""
    _, off, size = elf.sections['.text']
    text, base = elf.data[off:off + size], elf.sections['.text'][0]
    slot = {at: row[2] for at, row in lb.resolve.relocations(elf).items() if row[2] in starts}
    count = {start: [0, 0] for start in starts}
    for pattern, column in ((rb'(?s)[\xe8\xe9](?=(.{4}))', 0),
                            (rb'(?s)(?:\xff[\x15\x25]|\x8b[\x05\x0d\x15\x1d\x25\x2d\x35\x3d])(?=(.{4}))', 1)):
        for m in re.finditer(pattern, text):
            va = base + m.end() + 4 + struct.unpack('<i', m[1])[0]
            start = slot.get(va) if column else va
            if start in count:
                count[start][column] += 1
    return {start: tuple(row) for start, row in count.items()}


def controls(lb, path):
    one = lb.Elf(path)
    table = tls.objects(one)

    def lost(other):
        _, _, pairs, operand, thread, _ = tls.match(lb, one, other)
        return {a for a in one.fdes if a not in pairs.get(a, ())}, operand, thread
    got, operand, thread = lost(lb.Elf(path))
    print(f'control self-match: {len(one.fdes)} functions, {len(got)} lost, 0 expected')
    failures = int(bool(got))
    back = rr.referrers(lb, one, operand)
    symbols = one.symbols()

    def readers(base, only_direct=False):
        return {a for a, found in thread.items() if any(
            tls.owner(table, struct.unpack_from('<i', one.body(a), at)[0])[0] == base for at, direct in found
            if direct or not only_direct)}
    base, size, name = next(x for x in table if x[2] == '_rjem_je_tsd_tls')
    users = readers(base)

    def mutant(where, change):
        copy = lb.Elf(path)
        data = bytearray(copy.data)
        change(data, where)
        copy.data = bytes(data)
        return copy
    # 1. one field names the next byte of the object
    a = min(users, key=lambda f: (len(rr.closure(back, f)) < 5, len(rr.closure(back, f)), f))
    at = next(at for at, _ in thread[a] if tls.owner(table, struct.unpack_from('<i', one.body(a), at)[0])[0] == base)
    addr, off, _ = one.text_like(a)

    def shift(data, where):
        struct.pack_into('<i', data, where, struct.unpack_from('<i', data, where)[0] + 1)
    want = rr.closure(back, a) | {a}
    got, _, _ = lost(mutant(off + a - addr + at, shift))
    ok = got == want
    failures += not ok
    print(f'control field {a + at:#x} of {symbols[a]} one byte further: {len(got)} lost, {len(want)} expected, {"ok" if ok else "MISMATCH"}')
    # 2. an object's initial contents differ. An offset that is equal in both files and not an %fs displacement stays a
    # plain number, so in a self-match only the users by %fs displacement can be lost. std's destructor list has 22.
    base, size, name = next(x for x in table if '12thread_local11destructors4list5DTORS' in x[2])
    va, _, top = tls.segment(one)
    addr, off, _ = one.sections['.tdata']

    def flip(data, where):
        data[where] ^= 0xff
    free = next(k for k in range(size) if not any(va + top + base + k - j in one.slot for j in range(8)))
    want = set()
    for f in readers(base, True):
        want |= rr.closure(back, f) | {f}
    got, _, _ = lost(mutant(off + va + top + base + free - addr, flip))
    ok = bool(want) and got == want
    failures += not ok
    print(f'control initial byte {free} of {name}: {len(got)} lost, {len(want)} expected, {"ok" if ok else "MISMATCH"}')
    return failures


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--run', nargs='+', metavar='LABEL=ELF')
    ap.add_argument('--controls', metavar='ELF')
    args = ap.parse_args()
    lb = rr.load_tool()
    if args.controls:
        return controls(lb, args.controls)
    target = lb.Elf(lb.TARGET)
    if target.sha256 != lb.TARGET_SHA256:
        raise ValueError('not the #115 executable')
    records = HERE / 'records.json'
    if args.run:
        crates, windows = lb.local_crates(), lb.registered()
        SHARED.update(lb=lb, target=target, crates=crates, windows=windows)
        jobs = [x.split('=', 1) for x in args.run]
        lb.resolve.rodata_bounds(lb, target)                  # shared by the forked workers
        with multiprocessing.get_context('fork').Pool(3) as pool:
            measured = [pool.apply_async(measure_file, (v,)) for _, v in jobs]
            runs = {k: m.get() for (k, _), m in zip(jobs, measured)}
        records.write_text(json.dumps({'schema_version': 1, 'target_sha256': lb.TARGET_SHA256,
                                       'registered_windows': {'first_party': len(windows[0]), 'dependency': len(windows[1])},
                                       'runs': runs}, separators=(',', ':'), sort_keys=True) + '\n')
    doc = json.loads(records.read_text())
    print(f'{replay(lb, target, doc)} recorded first-party placements replayed on #115')
    found = shims(lb, target, SHIMS)
    if any(target.fdes.get(a) != size or found[a] != uses for a, (size, uses) in SHIMS.items()):
        raise ValueError(f'allocator shims differ: {found}')
    print('allocator shims of #115 (direct calls, .got slot uses):', {hex(a): uses for a, uses in found.items()})
    for label, run in doc['runs'].items():
        print(label, run['groups'], run['windows'], 'jemalloc', run['jemalloc'], 'locations', run['locations'])
        print(label, 'thread-local', {k: v for k, v in run['thread_local'].items() if k != 'objects'})
    return 0


if __name__ == '__main__':
    sys.exit(main())
