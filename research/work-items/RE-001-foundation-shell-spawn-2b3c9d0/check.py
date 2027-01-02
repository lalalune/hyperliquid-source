"""Verify the Tokio handoff used by both shell wait polls in Linux node #115."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

import capstone

sys.path.insert(0, 'research/work-items/RE-001-node115-foundation-json-time')
from replay import census as c, eh_frame_records, rebuild, unwind

HERE = Path(__file__).resolve().parent
START = 0x2b3c9d0
DESTS = [
    0x64e0848, 0x64e16c0, 0x6449b00, 0x64df590, 0x64df508, 0x64e7718,
    0x64dfdc8, 0x64dfdb8, 0x64df490, 0x64df4b0, 0x431a60, 0x64df6b8,
    0x64df4c0, 0x64df4a0, 0x63f0a50, 0x2ab0780, 0x64df4c0, 0x2aaf700,
    0x2ab55b0, 0x63f0a50, 0x64df4c0, 0x64df4c0,
]
GOT = {
    0x64e0848: (0x5cf2b50, 'Handle::current'),
    0x64e16c0: (0x64fee40, 'Id::next::NEXT_ID'),
    0x64df590: (0x63577f0, '_rjem_mallocx'),
    0x64e7718: (0x5cf5100, 'Spawner::spawn_task'),
    0x64dfdc8: (0x5ce8da0, 'drop_slow'),
    0x64dfdb8: (0x5ce86d0, 'drop_slow'),
    0x64df490: (0x141e251, 'handle_alloc_error'),
    0x64df4b0: (0x5ca84b0, 'Error as core::fmt::Display'),
    0x64df6b8: (0x1680e80, 'panic_fmt'),
    0x64df4c0: (0x1680cab, 'panic_in_cleanup'),
    0x64df4a0: (0x635de30, '_rjem_sdallocx'),
}
DROPS = {
    0x2ab0780: ('std::io::error::Error', 209, 209),
    0x2aaf700: ('task::core::Cell<tokio::runtime::blocking', 229, 194),
    0x2ab55b0: ('runtime::handle::Handle', 43, 43),
}
SLOTS = [
    (0x2b1d460, 'poll'), (0x2b2d620, 'schedule'), (0x2b2d580, 'dealloc'),
    (0x2b15630, 'try_read_output'), (0x2b19230, 'drop_join_handle_slow'),
    (0x2b17ab0, 'drop_abort_handle'), (0x2b2f8d0, 'shutdown'),
]


def digest(data):
    return sha256(data).hexdigest()


def resolve(a, code, off):
    return a + off + 4 + struct.unpack_from('<i', code, off)[0]


def symbol(obj, sym):
    return sym.name or obj.sections[sym['st_shndx']].name.removeprefix('.text.')


def extract(path):
    entries, funcs, defs = [], {}, {}
    for p in sorted(path.glob('driver.blocking.*.rcgu.o.rcgu.o')):
        obj = c.Obj(p)
        for s in obj.st.iter_symbols():
            if s.name.startswith('anon.') and isinstance(s['st_shndx'], int):
                defs[s.name] = obj, s
        for fn in obj.funcs:
            funcs.setdefault(fn[0], []).append(fn)
            if '14spawn_blocking' in fn[0] and len(fn[1]) == 742:
                entries.append((obj, fn))
    (obj, fn), = entries
    name, = c.demangle([fn[0]])
    if not (name.startswith('tokio::runtime::blocking::pool::spawn_blocking::')):
        raise AssertionError()
    return obj, fn, name, funcs, defs


def table(t, defs, sym):
    obj, s = defs[sym.name]
    j = s['st_shndx']
    if not (s['st_value'] == 0 and s['st_size'] == 80):
        raise AssertionError()
    if not (obj.bytes(j) == t.read(0x6449b00, 80) == bytes(56)+struct.pack('<QQQ', 96, 32, 48)):
        raise AssertionError()
    if not (sorted(obj.relocs[j]) == list(range(0, 56, 8))):
        raise AssertionError()
    for i, (va, role) in enumerate(SLOTS):
        kind, ref, add = obj.relocs[j][8*i]
        if not (kind == 1 and add == 0):
            raise AssertionError()
        label, = c.demangle([symbol(obj, ref)])
        if not (label.startswith('tokio::runtime::task::raw::'+role+'::')):
            raise AssertionError()
        if not (t.rel[0x6449b00+8*i] == va and va in t.fde):
            raise AssertionError()
        print('slot', hex(0x6449b00+8*i), hex(va), role)


def cleanup(target, funcs, key, va):
    fn, = funcs[key]
    body, ref = fn[1], target.body(va)
    role, m, n = DROPS[va]
    if not (role in c.demangle([key])[0] and (len(body), len(ref)) == (m, n)):
        raise AssertionError()
    info = dict(compiled=m, target=n, compiled_sha256=digest(body), target_sha256=digest(ref))
    if m == n:
        fields = c.rows_for(fn)
        stats = c.byte_progress.compare(body, ref, fields)
        if not (stats['relocation_qualified']):
            raise AssertionError()
        edges = [resolve(va, ref, r['offset']) for r in fields]
        expected = [0x64dfdc8, 0x64dfdb8] if m == 43 else [0x64df4a0]*4+[0x63f0a50]
        if not (edges == expected):
            raise AssertionError()
        info.update(raw=stats['raw_equal_bytes'], outside=stats['equal_non_relocation_bytes'],
                    edges=list(map(hex, edges)))
    print('cleanup', hex(va), info)
    return info


def compare(t, target, frame, path):
    obj, fn, name, funcs, defs = extract(path)
    body, ref = fn[1], target.body(START)
    if not (len(body) == len(ref) == frame['end']-START == 742):
        raise AssertionError()
    rel = c.rows_for(fn)
    stats = c.byte_progress.compare(body, ref, rel)
    if not (stats['relocation_qualified'] and stats['raw_equal_bytes'] == 654):
        raise AssertionError()
    labels, helpers = [], {}
    for r, (i, kind, sym, add), dest in zip(rel, fn[2], DESTS, strict=True):
        if not (add == -4 and resolve(START, ref, i) == dest):
            raise AssertionError()
        r.pop('symbol')
        key = symbol(obj, sym)
        label, = c.demangle([key])
        if dest == 0x6449b00:
            if not (i == 0xba and kind == 2):
                raise AssertionError()
            table(t, defs, sym)
            label = 'blocking task table'
        elif dest == 0x431a60:
            if not (kind == 2 and sym['st_size'] == 33):
                raise AssertionError()
            begin = sym['st_value']
            compiled = obj.bytes(sym['st_shndx'])[begin:begin+33]
            if not (compiled == t.read(dest, 33) == b"\x1eOS can't spawn worker thread: \xc0\0"):
                raise AssertionError()
            label = compiled.hex()
        elif dest == 0x64df508:
            if not (kind == 9 and target.imports[dest] == label == 'memcpy'):
                raise AssertionError()
        elif dest in GOT:
            va, token = GOT[dest]
            if not (kind == 9 and t.rel[dest] == va and token in label):
                raise AssertionError()
            if not (va in t.fde or va == 0x64fee40):
                raise AssertionError()
        elif dest == 0x63f0a50:
            if not (kind == 4 and label == target.plt_import(dest) == '_Unwind_Resume'):
                raise AssertionError()
        else:
            if not (kind == 4 and 'drop_in_place' in label):
                raise AssertionError()
            helpers[hex(dest)] = cleanup(target, funcs, key, dest)
        labels.append(label)
        print(hex(START+i), kind, add, hex(dest), label)

    def valid(buf):
        return (len(buf) == len(ref) and
                [resolve(START, buf, r['offset']) for r in rel] == DESTS and
                c.byte_progress.compare(body, buf, rel)['relocation_qualified'])

    if not (valid(ref) and not valid(ref[1:]) and not valid(ref[:-1]) and not valid(ref+b'\0')):
        raise AssertionError()
    if not (not valid(t.read(START+1, len(ref)))):
        raise AssertionError()
    for i in range(len(ref)):
        mutant = bytearray(ref)
        mutant[i] ^= 1
        if not (not valid(mutant)):
            raise AssertionError()
    for index, new in [(2, 0x6449ec0), (6, DESTS[7]), (7, DESTS[6]), (17, 0x2aba1d0)]:
        off = rel[index]['offset']
        mutant = bytearray(ref)
        struct.pack_into('<i', mutant, off, new-START-off-4)
        if not (c.byte_progress.compare(body, mutant, rel)['relocation_qualified']):
            raise AssertionError()
        if not (not valid(mutant)):
            raise AssertionError()
        print('rejected', hex(START+off), hex(new))
    if not (t.read(0x6449ec0+56, 24) == struct.pack('<QQQ', 88, 32, 48)):
        raise AssertionError()
    lsda = unwind(t, frame, obj, fn)
    print(hex(START), hex(frame['fde']), len(body), 654, len(rel), len(lsda)//2)
    row = dict(start=START, end=frame['end'], offset=0, component='foundation',
               dependency='vendored-crates', symbol='Shell task '+name,
               body_sha256=digest(body), target_body_sha256=digest(ref), relocations=rel,
               destinations=list(map(hex, DESTS)), names=labels, exception_table=lsda,
               got={hex(k): hex(v[0]) for k, v in GOT.items()}, helper_checks=helpers,
               slots={role: hex(va) for va, role in SLOTS},
               **{k: frame[k] for k in ('cie', 'fde', 'lsda')}, **stats)
    doc = dict(target_sha256=c.SHA, windows_total=1, bytes_total=742, raw_equal_bytes=654,
               windows=[row])
    return body, json.dumps(doc, indent=2).encode()+b'\n'


STAGE, READ, RELEASE = 0x2aae1b0, 0x2b15630, 0x2b19230
EDGES = {
    STAGE: [0x64df4a0]*3 + [0x63f0a50],
    READ: [0x64dfe80, 0x64df4a0, 0x6068d2, 0x644a460, 0x64df6b8, 0x64df4a0,
           0x63f0a50, STAGE, 0x63f0a50, 0x64df4c0],
    RELEASE: [-0x1130, 0x94cfc6, 0x64c5f08, 0x64df730, 0x5cdf410, 0x64e0510,
              STAGE, 0x5cdf410, 0x64e0510, 0x2aaf700, 0x64df4a0, 0x94cff5,
              0x64c5f20, 0x64df730, STAGE, 0x63f0a50, 0x64df4a0, 0x63f0a50,
              0x64e18e0, 0x64dfe88, 0x64dfe90, -0x460, -0x458, 0x64df4a0, 0x64df4c0],
}
TASK_GOT = {
    **GOT, 0x64dfe80: (0x5cdb250, 'can_read_output'),
    0x64df730: (0x1680e60, 'panicking::panic'), 0x64e0510: (0x5ca0d20, 'register'),
    0x64e18e0: (0x5cf6e20, 'TaskIdGuard'), 0x64dfe88: (0x5bb19f0, 'rust_panic_cleanup'),
    0x64dfe90: (0x6500090, 'GLOBAL_PANIC_COUNT'),
}


def data_label(t, obj, sym, defs, va):
    if va == 0x5cdf410:
        label = c.demangle([symbol(obj, sym)])[0]
        if not ('eager::destroy' in label and va in t.fde):
            raise AssertionError()
        return label
    if not isinstance(sym['st_shndx'], int):
        obj, sym = defs[sym.name]
    j = sym['st_shndx']
    data = obj.bytes(j)
    if va in (0x6068d2, 0x94cfc6, 0x94cff5):
        if not (data and data == t.read(va, len(data))):
            raise AssertionError()
        return data.decode()
    size, line, col = struct.unpack('<QII', data[8:])
    actual_size, l, n = struct.unpack('<QII', t.read(va+8, 16))
    if not ((l, n) == (line, col)):
        raise AssertionError()
    kind, source, add = obj.relocs[j][0]
    if not (kind == 1):
        raise AssertionError()
    i = source['st_value'] + add
    path = obj.bytes(source['st_shndx'])[i:i+size]
    suffix = b'/src/runtime/task/' + (b'core.rs' if va == 0x644a460 else b'state.rs')
    if not (path.endswith(suffix) and t.read(t.rel[va], actual_size).endswith(suffix)):
        raise AssertionError()
    return f'{suffix.decode()}:{line}:{col}'


def capacity_branch(compiled, captured):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    short = {i: (m, op) for i, _, m, op in md.disasm_lite(compiled, 0)}
    long = {i: (m, op) for i, _, m, op in md.disasm_lite(captured, 0)}
    if not (short[0x60] == long[0x64] == ('mov', 'rsi, qword ptr [rdi + 8]')):
        raise AssertionError()
    if not (short[0x64] == ('test', 'rsi, rsi') and short[0x67] == ('jle', '0x8c')):
        raise AssertionError()
    if not (long[0x68] == ('mov', 'rax, rsi') and long[0x6b] == ('neg', 'rax')):
        raise AssertionError()
    if not (long[0x6e] == ('jo', '0x95') and long[0x70] == ('jae', '0x95')):
        raise AssertionError()
    if not (short[0x69] == long[0x72] == ('mov', 'rdi, qword ptr [rdi + 0x10]')):
        raise AssertionError()
    if not (short[0x8c] == long[0x95] == ('pop', 'rbx')):
        raise AssertionError()
    for x in [0, 1, 2**63-1, 2**63, 2**63+1, 2**64-1]:
        # NEG overflows at signed MIN and clears CF only for zero.
        skip_target = x == 2**63 or x == 0
        skip_short = x >= 2**63 or x == 0
        if not ((skip_target == skip_short) == (x <= 2**63)):
            raise AssertionError()
        print('capacity', hex(x), 'skip target/short', skip_target, skip_short)


def result_rows(t, target, frames, directory):
    # Independently check the local panic-count TLS displacement in its slow path.
    if not (t.rel[0x64e06b0] == 0x5c9f140):
        raise AssertionError()
    if not (t.read(0x5c9f140, 14) == bytes.fromhex('6448833c25a0fbffff000f94c0c3')):
        raise AssertionError()
    selected = {}
    for units in (4, 1):
        defs, functions = {}, {}
        for path in sorted((directory/f'result{units}').glob('driver.*rcgu.o')):
            obj = c.Obj(path)
            for sym in obj.st.iter_symbols():
                if sym.name.startswith('anon.') and isinstance(sym['st_shndx'], int):
                    defs[sym.name] = obj, sym
            if 'driver.blocking.' not in path.name:
                continue
            for fn in obj.funcs:
                functions[fn[0]] = obj, fn
        if units == 4:
            _, spawn, _, _, _ = extract(directory/'result4')
            if not (c.byte_progress.compare(spawn[1], target.body(START), c.rows_for(spawn))['relocation_qualified']):
                raise AssertionError()
            spawn_obj = functions[spawn[0]][0]
            cell_ref, = [s for i, _, s, _ in spawn[2] if i == 0x2c4]
            obj, cell = functions[symbol(spawn_obj, cell_ref)]
            cell_ref = target.body(0x2aaf700)
            stats = c.byte_progress.compare(cell[1], cell_ref, c.rows_for(cell))
            if not (stats['relocation_qualified'] and len(cell_ref) == 194):
                raise AssertionError()
            if not ([resolve(0x2aaf700, cell_ref, i) for i, k, _, _ in cell[2] if k == 4] == [
                STAGE, STAGE, 0x2ab8fe0, 0x63f0a50]):
                raise AssertionError()
            print('result cell', stats['raw_equal_bytes'], stats['equal_non_relocation_bytes'],
                  'LSDA', len(unwind(t, frames[0x2aaf700], obj, cell))//2)
            for i, _, s, _ in cell[2]:
                if i in (0x25, 0x6f):
                    if not (len(functions[symbol(obj, s)][1][1]) == 199):
                        raise AssertionError()
            capacity_branch(functions[symbol(obj, cell[2][1][2])][1][1], target.body(STAGE))
            cases = [(STAGE, '::core::Stage<', 208)]
        else:
            cases = [(READ, '::raw::try_read_output::', 377),
                     (RELEASE, '::raw::drop_join_handle_slow::', 691)]
        if units == 4:
            alternate, = [fn for key, (_, fn) in functions.items() if len(fn[1]) == 208
                          and 'shell' in key and 'CoreStage' in key]
            control = c.byte_progress.compare(alternate[1], target.body(STAGE), c.rows_for(alternate))
            if not (not control['relocation_qualified'] and control['equal_non_relocation_bytes'] == 95):
                raise AssertionError()
            print('CoreStage', digest(alternate[1]), control['equal_non_relocation_bytes'], 192)
        for a, marker, size in cases:
            (obj, fn), = [(o, f) for o, f in functions.values() if len(f[1]) == size
                          and marker in c.demangle([f[0]])[0]]
            selected[a] = obj, fn, defs, functions
    rows = []
    for a, (obj, fn, defs, functions) in selected.items():
        body, code, rel = fn[1], target.body(a), c.rows_for(fn)
        frame = frames[a]
        if not (len(body) == len(code) == frame['end']-a):
            raise AssertionError()
        labels = []
        for r, (i, k, sym, ad), va in zip(rel, fn[2], EDGES[a], strict=True):
            r.pop('symbol')
            key = symbol(obj, sym)
            label, = c.demangle([key])
            if k in (22, 23):
                if not (struct.unpack_from('<i', code, i)[0] == va):
                    raise AssertionError()
                if k == 22:
                    if not ('CONTEXT' in label and ad == -4):
                        raise AssertionError()
                    r['relaxation'] = 'gottpoff-ie-le'
                else:
                    if not ('LOCAL_PANIC_COUNT' in label and va == -0x460+ad):
                        raise AssertionError()
                    r['tls_offset'] = -0x460
            else:
                if not (resolve(a, code, i) == va and ad == -4):
                    raise AssertionError()
                if k == 2:
                    label = data_label(t, obj, sym, defs, va)
                elif k == 9:
                    resolved, token = TASK_GOT[va]
                    if not (t.rel[va] == resolved and token in label):
                        raise AssertionError()
                else:
                    if not (k == 4):
                        raise AssertionError()
                    if va == 0x63f0a50:
                        if not (label == target.plt_import(va) == '_Unwind_Resume'):
                            raise AssertionError()
                    else:
                        if not ('drop_in_place' in label):
                            raise AssertionError()
                        if not ({STAGE: '::Stage<', 0x2aaf700: '::Cell<'}[va] in label):
                            raise AssertionError()
                        if not (len(functions[key][1][1]) == (199 if va == STAGE else 194)):
                            raise AssertionError()
            labels.append(label)
            print(hex(a+i), k, ad, hex(va), label)
        stats = c.byte_progress.compare(body, code, rel)
        if not (stats['relocation_qualified']):
            raise AssertionError()
        table_bytes = unwind(t, frame, obj, fn)
        print(hex(a), hex(frame['fde']), len(body), stats['raw_equal_bytes'],
              stats['equal_non_relocation_bytes'], len(rel), len(table_bytes)//2)
        def decoded(buf):
            return [struct.unpack_from('<i', buf, r['offset'])[0] if r['type'] in (22, 23)
                    else resolve(a, buf, r['offset']) for r in rel]

        if not (decoded(code) == EDGES[a]):
            raise AssertionError()
        for i in range(len(code)):
            changed = bytearray(code)
            changed[i] ^= 1
            if any(r['offset'] <= i < r['offset']+4 for r in rel):
                if not (decoded(changed) != EDGES[a]):
                    raise AssertionError()
            else:
                try:
                    result = c.byte_progress.compare(body, changed, rel)
                except ValueError:
                    if not (a == RELEASE):
                        raise AssertionError()
                    continue
                if not (not result['relocation_qualified']):
                    raise AssertionError()
        row = dict(start=a, end=frame['end'], component='foundation',
                   dependency='rust-core' if a == STAGE else 'vendored-crates',
                   symbol='Shell task '+c.demangle([fn[0]])[0].split('.llvm.')[0],
                   body_sha256=digest(body), target_body_sha256=digest(code), relocations=rel,
                   destinations=list(map(hex, EDGES[a])), names=labels, exception_table=table_bytes,
                   got={hex(k): hex(v[0]) for k, v in TASK_GOT.items() if k in EDGES[a]},
                   **{k: frame[k] for k in ('cie', 'fde', 'lsda')}, **stats)
        rows.append((row, body))
    return rows


def bundle(t, target, frames, directory):
    body, data = compare(t, target, frames[START], directory)
    entries = [(json.loads(data)['windows'][0], body)] + result_rows(t, target, frames, directory.parent)
    pool, rows = bytearray(), []
    for row, code in sorted(entries, key=lambda e: e[0]['start']):
        row['offset'] = len(pool)
        pool.extend(code)
        rows.append(row)
    doc = dict(target_sha256=c.SHA, windows_total=len(rows), bytes_total=len(pool),
               raw_equal_bytes=sum(r['raw_equal_bytes'] for r in rows), windows=rows)
    return bytes(pool), json.dumps(doc, indent=2).encode()+b'\n'


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', nargs=3, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    if not (len({p.resolve() for p in args.dirs}) == 3):
        raise AssertionError()
    t, target = c.Target(), rebuild.Target()
    if not (digest(t.raw) == c.SHA):
        raise AssertionError()
    print(c.SHA, capstone.__version__)
    cies, frames = eh_frame_records(t.raw)
    frame, = [f for f in frames if f['start'] == START]
    if not (cies[frame['cie']]['personality_slot'] == 0x64efa28):
        raise AssertionError()
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for a, site in [(0x2c7fa40, 0x2c7fb66), (0x2a91280, 0x2a913a6)]:
        if not ((site, 5, 'call', hex(START)) in md.disasm_lite(target.body(a), a)):
            raise AssertionError()
        print(hex(a), hex(site), 'calls', hex(START))
    frame_map = {f['start']: f for f in frames if f['start'] in [STAGE, READ, RELEASE, START, 0x2aaf700]}
    if not (all(cies[f['cie']]['personality_slot'] == 0x64efa28 for f in frame_map.values())):
        raise AssertionError()
    first, second = [bundle(t, target, frame_map, p) for p in args.dirs[:2]]
    if not (first == second):
        raise AssertionError()
    negative = extract(args.dirs[2])[1]
    ctrl = c.byte_progress.compare(negative[1], target.body(START), c.rows_for(negative))
    if not (not ctrl['relocation_qualified'] and ctrl['equal_non_relocation_bytes'] == 653):
        raise AssertionError()
    if not (negative[1][0x28c] == 0x8b and first[0][-742+0x28c] == 0x8d):
        raise AssertionError()
    print('alone', digest(negative[1]), ctrl['raw_equal_bytes'], ctrl['equal_non_relocation_bytes'])
    for file, data in zip(('bodies.bin', 'census.json'), first):
        if args.write:
            (HERE/file).write_bytes(data)
        if not ((HERE/file).read_bytes() == data):
            raise AssertionError()
        print(file, digest(data))
    c.HERE = HERE
    c.verify()


if __name__ == '__main__':
    main()
