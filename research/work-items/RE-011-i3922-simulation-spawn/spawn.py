"""RE-011 #3922. Static comparison of three Tokio blocking factories. MIT."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-011-i3922-call-result'))
from check_result import (byte_progress, check_plt, digest, direct, measure, name,
                          readers, registry, require, unwind)

BIN, DOC = HERE / 'spawn.bin', HERE / 'records.json'
CALL, EST = 0x2b3c190, 0x2b3a8c0
RANGE = 0x2b3daa0
TABLES = {RANGE: 0x64494c0, CALL: 0x6449ab0, EST: 0x644a1e0}
SLOTS = {
    RANGE: [0x2b230d0, 0x2b2d620, 0x2b2d530, 0x2b16880, 0x2b183b0, 0x2b177b0, 0x2b2eef0],
    CALL: [0x2b215d0, 0x2b2d620, 0x2b2d080, 0x2b14fd0, 0x2b1a8a0, 0x2b18030, 0x2b2e3f0],
    EST: [0x2b29f80, 0x2b2d620, 0x2b2d170, 0x2b15a80, 0x2b1ad20, 0x2b17cb0, 0x2b2e1e0],
}
ROLES = ['poll', 'schedule', 'dealloc', 'try_read_output', 'drop_join_handle_slow',
         'drop_abort_handle', 'shutdown']
CELL = {RANGE: 0x2ab6390, CALL: 0x2a98dc0, EST: 0x2a940a0}
WORK = {RANGE: 0x2ac5080, CALL: 0x2a93550, EST: 0x2ac5c70}
STAGE = {CALL: 0x2a97740, EST: 0x2ac9380}
HANDLERS = {RANGE: (0x2a0acc0, 0x2a0afd5), CALL: (0x2a2a0e0, 0x2a2a524), EST: (0x2a225c0, 0x2a229e9)}
ERROR, HANDLE, TRAILER = 0x2ab0780, 0x2ab55b0, 0x2ab8fe0
PANIC, FREE, RESUME, ARC = 0x64df4c0, 0x64df4a0, 0x63f0a50, 0x64dfdc0
MSG = b"\x1eOS can't spawn worker thread: \xc0\x00"
SLOW = 'alloc::sync::Arc<T,A>::drop_slow'
GOT = {
    0x64e0848: (0x5cf2b50, 'tokio::runtime::scheduler::Handle::current'),
    0x64e16c0: (0x64fee40, 'tokio::runtime::task::id::Id::next::NEXT_ID'),
    0x64df508: (None, 'memcpy'),
    0x64df590: (0x63577f0, '_rjem_mallocx'),
    0x64e7718: (0x5cf5100, 'tokio::runtime::blocking::pool::Spawner::spawn_task'),
    0x64dfdc8: (0x5ce8da0, SLOW), 0x64dfdb8: (0x5ce86d0, SLOW),
    0x64df490: (0x141e251, 'alloc::alloc::handle_alloc_error'),
    0x64df4b0: (0x5ca84b0, '<std::io::error::Error as core::fmt::Display>::fmt'),
    0x64df6b8: (0x1680e80, 'core::panicking::panic_fmt'),
    PANIC: (0x1680cab, 'core::panicking::panic_in_cleanup'),
    FREE: (0x635de30, '_rjem_sdallocx'), ARC: (0x5ce8580, SLOW),
    0x64e64c8: (0x5cee190, '<tokio::runtime::blocking::schedule::BlockingSchedule as tokio::runtime::task::Schedule>::schedule'),
}
EDGES = {TRAILER: [ARC, ARC, RESUME, PANIC], HANDLE: [0x64dfdc8, 0x64dfdb8], 0x2b2d620: [0x64e64c8]}
for root in TABLES:
    EDGES[root] = [0x64e0848, 0x64e16c0, 0x64df508, TABLES[root], 0x64df590, 0x64df508,
                   0x64e7718, 0x64dfdc8, 0x64dfdb8, 0x64df490, 0x64df4b0, 0x431a60,
                   0x64df6b8, PANIC, WORK[root], ERROR, PANIC, CELL[root], HANDLE, RESUME, PANIC, PANIC]
    if root == RANGE:
        # The smaller capture uses vector moves in place of the first memcpy.
        EDGES[root].pop(2)
        EDGES[SLOTS[root][2]] = [CELL[root], FREE, FREE, RESUME]
        continue
    EDGES[CELL[root]] = [ARC, STAGE[root], ARC, STAGE[root], PANIC, ARC, PANIC, TRAILER, RESUME, PANIC]
    EDGES[SLOTS[root][2]] = [CELL[root], FREE, FREE, RESUME]


def closure(a):
    if a == RANGE:
        return 'probe::range::{closure#0}'
    return 'probe::start<' + ('true' if a == CALL else 'false') + '>::{closure#0}'


def factories(directory, units, roots):
    found = {}
    for path in sorted((directory / str(units)).glob('probe.probe.*-cgu.*.rcgu.o')):
        obj = unwind.Object(path.read_bytes())
        for f in obj.functions():
            for a in roots:
                item = "probe::Row" if a == RANGE else "u8"
                if name(f[0][0]) == 'tokio::runtime::blocking::pool::spawn_blocking::<' + closure(a) + ', alloc::vec::Vec<' + item + '>>':
                    require(a not in found, 'ambiguous factory')
                    found[a] = (obj, *f)
    require(found.keys() == set(roots), 'missing factory')
    return found


def local(obj, idx):
    sh, val = obj.syms[idx][2:4]
    f, = [f for f in obj.functions() if f[1:3] == (sh, val)]
    return (obj, *f)


def table(obj, section, a, image, functions):
    addr = TABLES[a]
    data = obj.section(section)
    require(data == image.read(addr, 80, '.data.rel.ro') ==
            bytes(56) + struct.pack('<QQQ', 120 if a == RANGE else 656, 32, 48), 'task offsets')
    fields = obj.relocations(section)
    require(set(fields) == set(range(0, 56, 8)), 'slot set')
    slots = []
    for j, (role, dst) in enumerate(zip(ROLES, SLOTS[a], strict=True)):
        k, idx, add = fields[8*j]
        require((k, add) == (1, 0) and image.relative[addr+8*j] == dst, 'table binding')
        f = local(obj, idx)
        symbol = name(f[1][0])
        require(symbol.startswith('tokio::runtime::task::raw::' + role + '::<') and
                (role == 'schedule' or closure(a) in symbol), 'slot symbol')
        if dst in EDGES:
            functions[dst] = f
        slots.append(dict(offset=8*j, symbol=symbol, target=dst, target_size=image.fdes[dst]-dst,
                          object_size=f[-1], object_sha256=digest(obj.body(*f[2:])[0])))
    return dict(address=addr, data=data.hex(), slots=slots)


def placed(row, b, edges):
    out = bytearray(b)
    for r, dest in zip(row['relocations'], edges, strict=True):
        off = r['offset']
        struct.pack_into('<i', out, off, dest-row['start']-off-4)
    return bytes(out)


def resolve(obj, idx, objects):
    if obj.syms[idx][2]:
        return local(obj, idx)
    sym = obj.text(obj.syms[idx][0])
    child, = [(o, *f) for o in objects for f in o.functions() if sym in f[0]]
    return child


def compare_group(directory, image, target, roots, extra):
    functions = factories(directory, 3, roots)
    controls = factories(directory, 8, roots)
    objects = [unwind.Object(path.read_bytes()) for path in
               (directory / '3').glob('probe.probe.*-cgu.*.rcgu.o')]
    tables, rows, blob = {}, [], bytearray()
    helpers = {}
    for a in [*roots, HANDLE, 0x2b2d620, *extra]:
        f = functions[a]
        obj, _, sec, pos, size = f
        row, b, code = measure(f, a, image, target)
        frame = target.frame(a)
        row['cfa'] = frame['cfa'].hex()
        for field, dst in zip(row['relocations'], EDGES[a], strict=True):
            kind, idx, add = obj.relocations(sec)[pos+field['offset']]
            sym, _, sh, val, _ = obj.syms[idx]
            symbol = name(obj.text(sym))
            require(add == -4, 'addend')
            if dst in GOT:
                addr, label = GOT[dst]
                require(kind == 9 and symbol == label, 'GOT symbol')
                if addr is None:
                    require(image.imports[dst] == label, 'import')
                else:
                    require(image.relative[dst] == addr, 'relative')
                field['got_target'] = addr
            elif dst == 0x431a60:
                require(kind == 2 and obj.section(sh)[val:val+len(MSG)] ==
                        image.read(dst, len(MSG), '.rodata') == MSG, 'formatter')
                symbol = 'worker panic format'
            elif dst in TABLES.values():
                require(kind == 2 and dst == TABLES[a] and not val, 'table reference')
                if sh:
                    owner = obj
                else:
                    raw = obj.text(sym)
                    (owner, sh), = [(o, s) for o in objects for key, _, s, v, _ in o.syms
                                    if s and not v and o.text(key) == raw]
                tables[hex(a)] = table(owner, sh, a, image, functions)
                symbol = 'task table'
            elif dst == RESUME:
                require(kind == 4 and symbol == '_Unwind_Resume', 'resume')
            else:
                require(kind == 4, 'PLT32')
                child = resolve(obj, idx, objects)
                symbol = name(child[1][0])
                root, = [key for key in roots if a in (key, CELL[key], SLOTS[key][2])]
                labels = {WORK[root]: 'probe::Reader' if root == RANGE else closure(root), ERROR: 'std::io::error::Error',
                          HANDLE: 'tokio::runtime::handle::Handle', TRAILER: 'task::core::Trailer',
                          STAGE.get(root): 'task::core::Stage<', CELL[root]: 'task::core::Cell<'}
                require('drop_in_place' in symbol and labels[dst] in symbol, 'cleanup symbol')
                if dst in (CELL[root], STAGE.get(root)):
                    require(closure(root) in symbol, 'crossed task')
                if dst in EDGES:
                    if dst in functions:
                        require(functions[dst][1:] == child[1:] and functions[dst][0].data == child[0].data, 'inconsistent helper')
                    functions[dst] = child
                else:
                    info = dict(symbol=symbol, target_size=image.fdes[dst]-dst, object_size=child[-1],
                                object_sha256=digest(child[0].body(*child[2:])[0]))
                    require(helpers.setdefault(hex(dst), info) == info, 'helper disagreement')
            field.update(symbol=symbol, reference=dst)
        require(placed(row, b, EDGES[a]) == code, 'placement')
        if a in TABLES:
            caller, site = HANDLERS[a]
            require(direct(image, caller, a, 1) == [site], 'handler')
            row.update(caller=caller, site=site, source_offset=len(blob))
            fields = row['relocations']
            require(not byte_progress.compare(b, code, fields[1:])['relocation_qualified'], 'missing field')
            other = EST if a == CALL else CALL
            for ix in (3, 14, 17):
                changed = list(EDGES[a])
                changed[ix - int(a == RANGE)] = EDGES[other][ix]
                crossed = placed(row, b, changed)
                require(crossed != code and byte_progress.compare(b, crossed, fields)['relocation_qualified'],
                        'crossed dependency')
            alt = controls[a]
            raw, mask = alt[0].body(*alt[2:])
            require(len(raw) == size and mask == obj.body(sec, pos, size)[1], 'control shape')
            diff = byte_progress.compare(raw, code, fields)
            index = 681 if a == RANGE else 639
            require(diff['non_relocation_difference_offsets'] == [index] and
                    raw[index] == 0x8b and code[index] == 0x8d, 'error drop ABI')
            row['eight_units'] = dict(sha256=digest(raw), **diff)
            blob.extend(b)
        rows.append(row)
    return rows, blob, tables, helpers


def compare(directory, image, target):
    rows, blob, tables, helpers = compare_group(
        directory, image, target, [CALL, EST], [CELL[CALL], CELL[EST], TRAILER, 0x2b2d080, 0x2b2d170])
    require(blob[:732] == blob[732:], 'expected compiler twins')
    archive, data, more, gaps = compare_group(directory / 'range', image, target, [RANGE], [SLOTS[RANGE][2]])
    require(archive[1:3] == rows[2:4], 'shared handle and schedule')
    archive[0]['source_offset'] = len(blob)
    blob.extend(data)
    rows.insert(2, archive[0])
    rows.append(archive[3])
    tables.update(more)
    helpers = dict(simulation=helpers, archive=gaps)
    return dict(sha256=readers.SHA, records=rows[:3], witnesses=rows[3:], tables=tables,
                unmatched_helpers=helpers, resume=check_plt(image), panic_format=MSG.hex()), bytes(blob)


def register(rows):
    source, proof = [str(p.relative_to(Path.cwd())) for p in (BIN, DOC)]
    existing = registry.load()['windows']
    windows = []
    for j, r in enumerate(rows):
        a = r['start']
        ident = f'node115-i3922-spawn-{a:x}'
        for w in existing:
            if w['target'] == 'node115' and w['start'] < r['end'] and a < w['end']:
                require(w['id'] == ident and w['source']['body_sha256'] == r['source_body_sha256'],
                        f"overlap {w['id']}")
        method = 'archive range' if a == RANGE else 'eth_call' if a == CALL else 'eth_estimateGas'
        windows.append(dict(id=ident, component='evm-rpc', dependency='vendored-crates',
                            target='node115', start=a, end=r['end'], label=f'Tokio spawn_blocking for {method}',
                            target_body_sha256=r['target_body_sha256'],
                            source=dict(path=source, encoding='binary', offset=r['source_offset'],
                                        body_sha256=r['source_body_sha256']),
                            source_kind='Tokio 1.53.1 ThinLTO unplaced compiler object',
                            boundary_basis='Whole #115 FDE, CFA, LSDA, handler call and task table in spawn.py',
                            evidence=proof, relocations=dict(path=proof, pointer=['records', j, 'relocations'])))
    registry.upsert_windows(windows, shard='research/byte-windows/fp-evm-rpc.json',
                            evidence={p: digest(Path(p).read_bytes()) for p in (source, proof)})


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('build', nargs=2, type=Path)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    require(not args.build[0].samefile(args.build[1]), 'two build directories required')
    print('RE-011 #3922 node #115', readers.SHA)
    image, target = readers.Image(), unwind.load_target()
    doc, blob = compare(args.build[0], image, target)
    require((doc, blob) == compare(args.build[1], image, target), 'rebuild drift')
    data = (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode()
    if args.write:
        DOC.write_bytes(data)
        BIN.write_bytes(blob)
    require(DOC.read_bytes() == data and BIN.read_bytes() == blob, 'packet drift')
    print('start end bytes raw non-reloc fields LSDA-rows source-sha256')
    for r in doc['records'] + doc['witnesses']:
        print(hex(r['start']), hex(r['end']), r['bytes'], r['raw_equal_bytes'],
              r['equal_non_relocation_bytes'], len(r['relocations']), len(r['sites'] or []),
              r['source_body_sha256'])
    for a, v in doc['tables'].items():
        print(a, hex(v['address']), 'target object')
        for slot in v['slots']:
            print(hex(slot['target']), slot['target_size'], slot['object_size'])
    for group, gaps in doc['unmatched_helpers'].items():
        for a, h in gaps.items():
            print('open', group, a, h['target_size'], h['object_size'])
    print('two builds agree, 2 distinct factory bodies, target-informed placement agrees')
    print('rejected: shortened frame, opcode, missing field, swapped table/work/cell, 8 CGUs +639/+681')
    if args.register:
        register(doc['records'])
