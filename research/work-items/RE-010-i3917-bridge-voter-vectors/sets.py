"""RE-010 #3917. Trace the three voter collectors through linked set and slice code."""
import argparse
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
PACKETS = Path.cwd()/'research/work-items'
sys.path.insert(0, str(PACKETS/'RE-010-i3917-bridge-voter-vectors'))
import collect
from collect import (ALLOC, FREE, ERROR, GROW, RESUME, ROOT, Image, checked, destination,
                     digest, pc_rela, reject, relocs, require, size, v, validate)
from steps import direct, calls
from growth import FINISH, GOT
from linked import resume

def build(path):
    collect.build(path)
    base = path/'base.rs'
    original = base.read_text()
    main = path/'src/main.rs'
    w = (collect.HERE/'witness.rs').read_text()
    main.write_text(main.read_text().replace('fn main() {', w+'fn main() {\n    black_box(reserve_large as *const ());'))
    source = main.read_text().replace('fn share(rule:', '#[no_mangle]\npub fn share(rule:')
    prior = (PACKETS/'RE-010-node115-l1-shared-quorum-and-get-twins/probe/src/lib.rs').read_text()
    first = prior.index('#[inline(never)]\npub fn use_addr_into_iter')
    end = prior.index('#[inline(never)]\npub fn keep_fi1')
    source += '\n'+prior[first:end]
    outputs = []
    for name, suffix in [('control', ''), ('base', (HERE/'context.rs').read_text())]:
        if suffix:
            for field in ('first', 'second'):
                old = f'self.{field}.iter().map(|(k, _)| k).cloned().collect()'
                require(source.count(old) == 1, 'projection')
                source = source.replace(old, f'key_set(&self.{field})')
            source += '\n'+(HERE/'project.rs').read_text()
        main.write_text(source)
        base.write_text(original+suffix)
        lib = f'lib{name}.rlib'
        subprocess.run(['rustc', '+1.95.0', '--crate-type=rlib', '--crate-name=base', '--edition=2024',
                        '-Copt-level=3', '-Coverflow-checks=yes', '-Cembed-bitcode=yes',
                        '-Ccodegen-units=32', 'base.rs', '-o', lib], cwd=path, check=True)
        subprocess.run(['cargo', '+1.95.0', 'rustc', '-j4', '--offline', '--locked', '--release',
                        '--bin', 'node115_error_drop', '--', '--extern', f'base={lib}',
                        '--extern', 'hard_quorum_policy=libhard_quorum_policy.rlib',
                        '-Clink-arg=-Wl,--emit-relocs', '-Ccodegen-units=16'], cwd=path, check=True)
        outputs.append((path/'target/release/node115_error_drop').read_bytes())
    return outputs


NARROW, WIDE, ADDRESS = 0x451d640, 0x451e6e0, 0x451f3b0
OOM, PANIC, UNWRAP = 0x64df490, 0x64df730, 0x64df830
CMP, MOVE, COPY = 0x64dfb50, 0x64df568, 0x64df508
SLOTS = {
    0x64e4e18: (0x36e3320, 'driftsort_main'), 0x64e4e08: (0x36e2eb0, 'driftsort_main'),
    0x64e98a0: (0x42e26a0, 'quicksort'), 0x64e9e48: (0x42e4a30, 'quicksort'),
}
IMPORTS = {CMP: 'memcmp', MOVE: 'memmove', COPY: 'memcpy'}
FUNCTIONS = {**GOT, **SLOTS, OOM: (0x141e251, 'handle_alloc_error'),
             PANIC: (0x1680e60, 'panicking5panic'), UNWRAP: (0x1680c10, 'unwrap_failed')}
ASSERTIONS = {0x4585c0: b'assertion failed: idx < CAPACITY', 0x797cfc: b'assertion failed: len > 0',
              0x797ed4: b'assertion failed: old_left_len >= count'}
BULK = [ALLOC, ALLOC, ALLOC, FREE, MOVE, COPY, MOVE, COPY, OOM, OOM, 0x4585c0, 0x64650b0,
        PANIC, 0x797cfc, 0x6465038, PANIC, OOM, 0x64650c8, UNWRAP, 0x797ed4, 0x64651a0,
        PANIC, FREE, FREE, RESUME]
CLEANUP = 0x64df4c0
FUNCTIONS[0x64df520] = (0x1681da0, 'panic_const_add_overflow')
FUNCTIONS[CLEANUP] = (0x1680cab, 'panic_in_cleanup')
HELPERS = {0x36c7f70: 'has_quorum', 0x392ffe0: '4drop', 0x3935fe0: '4drop',
           0x3935f50: '4drop', 0x41f7c40: 'share', 0x39094e0: 'dying_next'}
EDGES = {
    0x3686d90: ('6quorum', [WIDE, 0x36c7f70, 0x392ffe0, 0x37c6450, 0x3935fe0, 0x392ffe0, RESUME, CLEANUP]),
    0x36872c0: ('6quorum', [NARROW, 0x36c7f70, 0x392ffe0, 0x37c9b00, 0x3935fe0, 0x392ffe0, RESUME, CLEANUP]),
    0x3687710: ('6quorum', [NARROW, 0x36c7f70, 0x392ffe0, ADDRESS, 0x41f7c40, 0x39094e0,
                           0x3935f50, 0x392ffe0, RESUME, CLEANUP]),
}
for root, vec, step, bulk, short, slot, drift, quick in [
    (WIDE, 0x3daacf0, 0x37c5530, 0x354faf0, 0x4376e80, 0x64e4e18, 0x3df8160, 0x64e98a0),
    (NARROW, 0x3dd9f10, 0x37c9490, 0x354faf0, 0x4376e80, 0x64e4e18, 0x3df8160, 0x64e98a0),
    (ADDRESS, 0x3db3ff0, 0x37c5980, 0x3547170, 0x436ebb0, 0x64e4e08, 0x3e4aa90, 0x64e9e48),
]:
    EDGES[root] = ('BTreeSet', [vec, ALLOC, bulk, FREE, short, OOM, slot, FREE, RESUME])
    EDGES[vec] = ('SpecFromIter', [step, ERROR, ALLOC, step, GROW, ERROR, FREE, RESUME])
    EDGES[bulk] = ('bulk_push', BULK)
    EDGES[short] = ('insertion_sort_shift_left', [CMP])
    EDGES[SLOTS[slot][0]] = ('driftsort_main', [ERROR, ALLOC, drift, FREE, ERROR, RESUME, FREE, RESUME])
    EDGES[drift] = ('drift4sort', [quick, CMP, CMP, CMP, COPY, quick, quick, COPY, CMP, CMP, quick])
EDGES[GROW] = ('do_reserve_and_handle', [ERROR, FINISH, ERROR])
EDGES[FINISH] = ('finish_grow', [0x64df580, 0x64df588, 0x64df590, ALLOC])

# Follow both links from drift, including the return into the same drift body.
BOUNDS = [0x7c95f1, 0x64840d0, 0x64df6b8, 0x64840e8, 0x64df570]
ASSERTIONS[0x7c95f1] = b'mid > len'
FUNCTIONS.update({0x64df6b8: (0x1680e80, 'panic_fmt'), 0x64df570: (0x16817e0, 'slice_index_fail'),
                  0x64dfb58: (0x1686060, 'panic_on_ord_violation')})
EDGES[0x42e26a0] = ('quicksort', [CMP, CMP, 0x4361b20, CMP, CMP, COPY, 0x64e98a0, CMP,
                                 COPY, 0x3df8160, 0x43b34e0] + BOUNDS)
EDGES[0x42e4a30] = ('quicksort', [0x43893e0, CMP, CMP, 0x435cfa0, CMP, CMP, COPY,
                                 0x64e9e48, CMP, COPY, 0x3e4aa90] + BOUNDS)
for pivot in [0x4361b20, 0x435cfa0]:
    EDGES[pivot] = ('median3_rec', [pivot] * 3 + [CMP, CMP])
for small, comparisons in [(0x43b34e0, 5), (0x43893e0, 7)]:
    EDGES[small] = ('small_sort_general_with_scratch', [CMP] * comparisons + [0x64dfb58, COPY, RESUME])


def bind(n, p, text, syms, links, pc, t, a):
    kind, add, idx = text[pc]
    sym = syms.get_symbol(idx)
    row = dict(type=kind, addend=add, symbol=sym.name, target_va=t, probe_va=a, width=4)
    require(links.setdefault(t, a) == a, 'inconsistent edge')
    if t in IMPORTS:
        require((kind, add) == (9, -4) and sym.name == IMPORTS[t] == n.dynamic[t] == p.dynamic[a],
                'import')
    elif t in FUNCTIONS:
        fn, role = FUNCTIONS[t]
        dest = int(p.dynamic[a], 16)
        require((kind, add) == (9, -4) and n.dynamic[t] == hex(fn) and dest == sym['st_value']
                and role in sym.name and links.setdefault(fn, dest) == dest, 'GOT link')
        row.update(node_function=fn, probe_function=dest, node_size=size(n, fn), probe_size=size(p, dest))
    elif t == RESUME:
        require((kind, add, sym.name) == (4, -4, '_Unwind_Resume'), 'PLT')
        row.update(node_slot=resume(ELFFile(io.BytesIO(n.data)), n.read, t),
                   probe_slot=resume(ELFFile(io.BytesIO(p.data)), p.read, a))
    elif kind == 2:
        pc_rela(text, syms, pc, a-pc-4, 2)
        if t in (0x451210, 0x450170):
            require(n.read(t, 16) == p.read(a, 16), 'u64 conversion constant')
            row.update(constant=n.read(t, 16).hex())
        elif t in ASSERTIONS:
            msg = ASSERTIONS[t]
            require(n.read(t, len(msg)) == p.read(a, len(msg)) == msg, 'assertion')
            row.update(message=msg.decode())
        else:
            x, y = [v.meaning(im.data, im.sections, im.dynamic, im.symbols, 2, addr)
                    for im, addr in [(n, t), (p, a)]]
            suffix = {0x64841f0: '/iter/traits/accum.rs:204:1',
                      0x64840d0: '/slice/sort/stable/quicksort.rs:77:31',
                      0x64840e8: '/slice/sort/stable/quicksort.rs:71:23'}.get(t)
            require(x == y and (x.endswith(suffix) if suffix else '/collections/btree/' in x), 'Location')
            row.update(location=x)
    else:
        pc_rela(text, syms, pc, a-pc-4, 4)
        name, length = p.symbols[a]
        require(EDGES.get(t, (HELPERS.get(t, 'tree_next'),))[0] in name and size(p, a) == length, 'linked symbol')
        row.update(helper=name, node_size=size(n, t), probe_size=length)
    return row


def compare(n, p, text, syms, links, t, a, spec=None):
    role, refs = EDGES[t] if spec is None else spec
    length = size(n, t)
    name, count = p.symbols[a]
    require(role in name and count == length == size(p, a), f'{t:#x} extent')
    x, y = n.read(t, length), p.read(a, length)
    fields = []
    offsets = sorted(k-a for k in text if a <= k < a+length)
    for off, dst in zip(offsets, refs, strict=True):
        require(destination(x, t, off) == dst, 'node reference')
        row = bind(n, p, text, syms, links, a+off, dst, destination(y, a, off))
        fields.append(dict(offset=off, **row))
    # A recursive rel32 can already agree before normalization. Test the
    # field inventory independently of byte equality in that case too.
    def check(candidate, entries):
        require([r['offset'] for r in entries] == offsets, 'incomplete RELA inventory')
        return validate(candidate, x, a, t, entries)

    result = check(y, fields)
    left, right = n.extract(t, length, fields), p.extract(a, length, fields)
    for key in ['frame', 'common'] + (['table'] if left['lsda'] else []):
        u, w = [checked(r, key, bytes.fromhex(r[key])) for r in (left, right)]
        if t == 0x41f7c40 and key == 'frame':
            require(len(u) == 84 and len(w) == 88 and u[4:]+bytes(4) == w[4:], 'member CFI padding')
        elif t == 0x36e3320 and key == 'frame':
            require(len(u) == 76 and len(w) == 80 and u[4:]+bytes(4) == w[4:], 'CFI padding')
        else:
            require(u == w, 'unwind '+key)
    reject(validate, y[:-1], x, a, t, fields)
    for j in {0, length//2, length-1}:
        bad = bytearray(y)
        bad[j] ^= 1
        reject(validate, bad, x, a, t, fields)
    for j, r in enumerate(fields):
        reject(check, y, fields[:j]+fields[j+1:])
        for side in ('target_va', 'probe_va'):
            bad = fields.copy()
            bad[j] = dict(r, **{side:r[side]+1})
            reject(validate, y, x, a, t, bad)
    return dict(node=left, probe=right, symbol=name, source=y.hex(), target_sha256=digest(x),
                relocations=fields, comparison=result)


def examine(n, data):
    p = Image(data, False)
    text, syms = relocs(ELFFile(io.BytesIO(data)), 'text')
    links, paths = {}, []
    for tracker, quorum, roots in [(0x368acd0, 0x3686d90, [WIDE]), (0x368b9d0, 0x36872c0, [NARROW]),
                                   (0x368d380, 0x3687710, [NARROW, ADDRESS])]:
        c, = [a for a, (s, _) in p.symbols.items() if s == f'a{tracker:x}']
        a, = {d for _, d in direct(p, c) if p.symbols.get(d, ('',))[0].endswith('6quorum')}
        require(len(calls(n, tracker, quorum)) == len(calls(p, c, a)) == 2, 'two decisions')
        links[quorum] = a
        for site in calls(p, c, a):
            pc_rela(text, syms, site+1, a-site-5, 4)
        sets = [(q, d) for q, d in direct(p, a) if 'BTreeSet' in p.symbols.get(d, ('',))[0]
                and p.symbols[d][0].endswith('9from_iter')]
        for t, (q, d) in zip(roots, sets, strict=True):
            site, = calls(n, quorum, t)
            pc_rela(text, syms, q+1, d-q-5, 4)
            paths.append(dict(tracker=tracker, quorum=quorum, site=site, target=t,
                              probe_tracker=c, probe_quorum=a, probe_site=q, probe=d))
            links.setdefault(t, d)
    rows = [compare(n, p, text, syms, links, t, links[t]) for t in EDGES]
    require(paths[1]['probe'] == paths[2]['probe'], 'shared narrow collector')
    return dict(target_sha256=v.SHA, paths=paths, records=rows)


def measure(n, control, data):
    result = examine(n, data)
    p = Image(control, False)
    text, syms = relocs(ELFFile(io.BytesIO(control)), 'text')
    negative = []
    for a, (name, length) in sorted(p.symbols.items()):
        if 'BTreeSet' not in name or not name.endswith('9from_iter') or length != 422:
            continue
        site, = [q for q, d in direct(p, a) if p.symbols.get(d, ('',))[0].endswith('driftsort_main')]
        target = destination(p.read(site, 5), site, 1)
        pc_rela(text, syms, site+1, target-site-5, 4)
        negative.append(dict(start=a, site=site, sort=target, body=p.read(a, length).hex()))
    require(len(negative) == 3, 'control collectors')
    result.update(control=negative)
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    data = (ROOT/'artifacts/node/115/hl-node').read_bytes()
    require(digest(data) == v.SHA, 'target')
    n = Image(data, True)
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as d:
        result = measure(n, *build(Path(d)/'first'))
        require(result == measure(n, *build(Path(d)/'second')), 'rebuild')
    raw = json.dumps(result, indent=1, sort_keys=True)+'\n'
    path = HERE/'sets.json'
    if args.write:
        path.write_text(raw)
    require(path.read_text() == raw, 'record drift')
    print('RE-010 #3917 #115', v.SHA)
    print('Paired linked builds. Three 422-byte control collectors call the sort directly.')
    for row in result['records']:
        r = row['comparison']
        print(hex(row['node']['start']), hex(row['node']['end']), r['raw_equal_bytes'], '/',
              r['bytes'], 'raw equal,', r['equal_non_relocation_bytes'], 'equal outside',
              len(row['relocations']), 'RELA fields')
    print('Rejected flips, truncations, omitted and redirected fields. Shared narrow collector counted once.')


if __name__ == '__main__':
    main()
