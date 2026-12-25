"""RE-009 #3910. Verify point task creation, Cell cleanup and the task table. MIT."""
import argparse
import io
import json
from pathlib import Path
import struct
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

WORK = Path('research/work-items')
sys.path.insert(0, str(WORK / 'RE-011-i3922-simulation-spawn'))
import spawn as sibling
from spawn import (byte_progress, check_plt, digest, direct, name, readers, require,
                   resolve, unwind)

HERE = Path(__file__).resolve().parent
POINT, TABLE, CELL = 0x2b3ddb0, 0x6449510, 0x2ab7290
POLL, STAGE, DEALLOC = 0x2b2be60, 0x2ab3c40, 0x2b2cf40
CALLER, SITE = 0x2a191e0, 0x2a1934e
CLOSURE = 'block_join::point::{closure#0}'
POOL = 'tokio::runtime::blocking::pool::spawn_blocking::<'
READER = sibling.WORK[sibling.RANGE]
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'


def rel32(data, start, off):
    return start + off + 4 + struct.unpack_from('<i', data, off)[0]


def target_body(image, a):
    return image.read(a, image.fdes[a] - a, '.text')


def disassembly(image):
    cs = Cs(CS_ARCH_X86, CS_MODE_64)
    lines = [f'Linux x86-64 node #115 {SHA}']
    for a, end in [(0x2a19317, 0x2a19374), (POINT, image.fdes[POINT]),
                   (DEALLOC, image.fdes[DEALLOC]), (CELL, image.fdes[CELL])]:
        lines.append(f'[{a:#x}, {end:#x})')
        instructions = list(cs.disasm(image.read(a, end-a, '.text'), a))
        require(sum(i.size for i in instructions) == end-a, 'undecoded bytes')
        lines.extend(f'{i.address:#x}  {i.mnemonic} {i.op_str}'.rstrip() for i in instructions)
    return ('\n'.join(lines)+'\n').encode()


def caller(image):
    code = target_body(image, CALLER)
    require(image.fdes[CALLER] == 0x2a195a7 and
            direct(image, CALLER, POINT, 1) == [SITE] and
            direct(image, CALLER, 0x2e4b3d0, 1) == [0x2a1936f], 'point reader caller')
    loc = rel32(code, CALLER, 0x2a19345 - CALLER)
    raw = image.read(loc, 24, '.data.rel.ro')
    path = image.relative[loc]
    require((loc, path) == (0x6443d58, 0x4326c1) and
            raw == struct.pack('<QQII', 0, 14, 116, 5) and
            image.read(path, 14, '.rodata') == b'base/src/lu.rs', 'caller Location')
    return dict(start=CALLER, end=image.fdes[CALLER], sha256=digest(code), site=SITE,
                poll_handle=0x2e4b3d0, location=loc, file=path, line=116, column=5)


def prior(image, stage):
    # Revalidate the sibling's actual references instead of decoding any fields
    # from the point factory or Cell to choose their own bindings.
    doc = json.loads(sibling.DOC.read_bytes())
    require(doc['sha256'] == SHA, 'sibling target')
    result = {}
    for a, old, new in [(sibling.RANGE, sibling.TABLES[sibling.RANGE], TABLE),
                        (sibling.CELL[sibling.CALL], sibling.STAGE[sibling.CALL], stage)]:
        row, = [r for r in doc['records'] + doc['witnesses'] if r['start'] == a]
        code = target_body(image, a)
        require(row['end'] == image.fdes[a] and digest(code) == row['target_body_sha256'],
                'sibling body')
        refs = []
        for field in row['relocations']:
            addr = rel32(code, a, field['offset'])
            require(field['addend'] == -4 and addr == field['reference'], 'sibling binding')
            if addr == old:
                addr = new
            if addr == sibling.CELL[sibling.RANGE]:
                addr = CELL
            refs.append(addr)
        result[POINT if a == sibling.RANGE else CELL] = refs
    require(result[POINT].count(TABLE) == result[POINT].count(CELL) == 1 and
            result[CELL].count(STAGE) == 2, 'specialized bindings')
    return result


def point_edges(image):
    # The registered point poll, its deallocator and two cancellation paths
    # supply the point-specific destinations independently of the two subjects.
    poll = target_body(image, POLL)
    record, = json.loads((WORK / 'RE-009-i3910-point-task/census.json').read_bytes())['records']
    require(record['target_sha256'] == digest(poll) and record['start'] == POLL,
            'point poll witness')
    refs = {}
    for what in ('Cell', 'Stage'):
        fields = [r for r in record['relocations'] if 'task..core..' + what in r['symbol']]
        refs[what] = [rel32(poll, POLL, r['offset']) for r in fields]
        require(all(r['kind'] == 4 and r['addend'] == -4 and
                    poll[r['offset']-1] == 0xe8 for r in fields), 'point poll calls')
    require(refs == {'Cell': [CELL], 'Stage': [STAGE] * 3}, 'point task family')
    require(direct(image, POLL, 0x2698f40, 1) == [0x2b2c078], 'synchronous point lookup')
    return prior(image, refs['Stage'][0])


def factory(directory):
    objs = [unwind.Object(p.read_bytes()) for p in sorted(directory.glob('block_join-*.rcgu.o'))]
    f, = [(o, *fn) for o in objs for fn in o.functions()
          if 'spawn_blocking' in fn[0][0] and name(fn[0][0]).startswith(POOL + CLOSURE + ',')]
    label = name(f[1][0])
    require('core::result::Result<node115_archive_block::EvmArchiveBlock<' in label and
            '::checked::CheckedBlock' in label and '::async_reader::ReaderError' in label,
            'point output type')
    return f, objs


def measure(f, a, image, target):
    # The shared comparison verifies the compiler symbol and FDE ranges, full
    # CFA program, normalized CIE, personality, LSDA, filters and opcode controls.
    row, body, code = sibling.measure(f, a, image, target)
    obj, symbols, sec, pos, size = f
    for r in row['relocations']:
        off = r['offset']
        require(r['addend'] == -4 and body[off:off+4] == bytes(4), 'unplaced RELA')
    elf = ELFFile(io.BytesIO(obj.data))
    lsda = elf.get_section_by_name('.gcc_except_table.' + symbols[0]).data()
    require(lsda == image.read(row['lsda'], len(lsda), '.gcc_except_table'), 'exception bytes')
    row.update(unplaced=body.hex(), cfa=target.frame(a)['cfa'].hex(), lsda_hex=lsda.hex(),
               unplaced_sha256=row.pop('source_body_sha256'))
    return row, body, code


def table_section(f, objects):
    o, _, sec, pos, _ = f
    k, idx, add = o.relocations(sec)[pos + 0xc4]
    sym, _, sh, val, _ = o.syms[idx]
    require((k, add, val) == (2, -4, 0), 'table PC32')
    if sh:
        return o, sh
    symbol = o.text(sym)
    entry, = [(owner, n) for owner in objects for key, _, n, v, _ in owner.syms
              if n and v == 0 and owner.text(key) == symbol]
    return entry


def task_table(f, objects, image):
    addr, = [a for a, v in image.relative.items() if v == POLL]
    require(addr == TABLE, 'unique point poll slot')
    o, sh = table_section(f, objects)
    table = o.section(sh)
    require(ELFFile(io.BytesIO(o.data)).get_section(sh).name.startswith('.data.rel.ro'),
            'table input section')
    require(table == bytes(56) + struct.pack('<QQQ', 0x420, 32, 48), 'task offsets')
    relas = o.relocations(sh)
    require(set(relas) == set(range(0, 56, 8)), 'absolute slot set')
    target_data = image.read(TABLE, 80, '.data.rel.ro')
    dyn = ELFFile(io.BytesIO(image.data)).get_section_by_name('.rela.dyn').data()
    dynamic = {a: (k, v) for a, k, v in struct.iter_unpack('<QQq', dyn) if TABLE <= a < TABLE+80}
    prior_doc = json.loads((WORK / 'RE-009-i3910-a-point-versions/records.json').read_bytes())
    require(prior_doc['sha256'] == SHA and prior_doc['table'] == TABLE, 'version evidence')
    refs, slots, funcs = [], [], {}
    for j, (role, row) in enumerate(zip(sibling.ROLES, prior_doc['target'], strict=True)):
        offset = j * 8
        kind, idx, add = relas[offset]
        child = resolve(o, idx, objects)
        label = name(child[1][0])
        require((kind, add) == (1, 0) and
                label.startswith('tokio::runtime::task::raw::' + role + '::<') and
                '::BlockingSchedule' in label and (role == 'schedule' or CLOSURE in label),
                'callback role')
        dest = row['start']
        data = target_body(image, dest)
        require(row['slot'] == j and row['sha256'] == digest(data) and len(data) == row['length']
                and image.relative[addr + offset] == dest, 'point callback binding')
        refs.append(dict(offset=offset, kind=8, addend=dest))
        raw, _ = child[0].body(*child[2:])
        slots.append(dict(offset=offset, role=role, symbol=label, kind=kind, addend=add,
                          object_size=len(raw), object_sha256=digest(raw), target=dest,
                          target_size=len(data), target_sha256=digest(data)))
        funcs[dest] = child
    require(slots[2]['target'] == DEALLOC and slots[3]['target'] == 0x2b16f30, 'task methods')
    stats = byte_progress.compare_data(table, target_data, refs, dynamic, addr)
    require(stats['raw_equal'] and stats['non_relocation_bytes'] == 24, 'RELRO bytes')
    for r in refs:
        wrong = [dict(x, addend=x['addend'] + (x == r)) for x in refs]
        try:
            byte_progress.compare_data(table, target_data, wrong, dynamic, addr)
        except ValueError:
            continue
        raise ValueError('accepted wrong callback relocation')
    for i in (56, 64, 72):
        bad = bytearray(table)
        bad[i] ^= 1
        require(not byte_progress.compare_data(bad, target_data, refs, dynamic, addr)
                ['relocation_qualified'], 'changed task offsets')
    return (dict(address=addr, sha256=digest(table), slots=slots, relocations=refs, **stats),
            table, funcs)


def local_calls(a, obj, objects, fields, refs, image):
    o, _, sec, pos, _ = obj
    children = {}
    labels = {sibling.HANDLE: 'tokio::runtime::handle::Handle',
              sibling.ERROR: 'std::io::error::Error', READER: CLOSURE,
              sibling.TRAILER: 'tokio::runtime::task::core::Trailer',
              CELL: 'tokio::runtime::task::core::Cell<',
              STAGE: 'tokio::runtime::task::core::Stage<'}
    arcs = []
    for r, addr in zip(fields, refs, strict=True):
        kind, idx, addend = o.relocations(sec)[pos + r['offset']]
        key, _, sh, val, _ = o.syms[idx]
        symbol = name(o.text(key))
        if addr in sibling.GOT:
            dest, label = sibling.GOT[addr]
            require(kind == 9 and symbol == label, 'GOT role')
            if dest is None:
                require(image.imports[addr] == 'memcpy', 'memcpy import')
            else:
                require(image.relative[addr] == dest, 'GOT RELATIVE')
            if symbol == sibling.SLOW:
                arcs.append(o.text(key))
            r['got_target'] = dest
        elif addr == TABLE:
            require(kind == 2 and r['offset'] == 0xc4 and a == POINT, 'point task table')
            symbol = 'task table'
        elif addr == 0x431a60:
            msg = sibling.MSG
            require(kind == 2 and o.section(sh)[val:val+len(msg)] ==
                    image.read(addr, len(msg), '.rodata') == msg, 'panic formatter')
            symbol = 'worker panic format'
        elif addr == sibling.RESUME:
            require(kind == 4 and symbol == '_Unwind_Resume', 'unwind resume')
        else:
            child = resolve(o, idx, objects)
            symbol = name(child[1][0])
            require(kind == 4 and symbol.startswith('core::ptr::drop_in_place::<' + labels[addr])
                    and (addr not in (CELL, STAGE) or CLOSURE in symbol), 'cleanup role')
            require(children.setdefault(addr, child) == child, 'duplicate symbol')
        r.update(symbol=symbol, reference=addr)
    require(len(set(arcs)) == (2 if a == POINT else 1), 'Arc specializations')
    return children


def place(start, fields, refs, body):
    out = bytearray(body)
    for r, addr in zip(fields, refs, strict=True):
        off = r['offset']
        struct.pack_into('<i', out, off, addr + r['addend'] - (start + off))
    return bytes(out)


def validate(a, row, body, code, refs):
    fields = row['relocations']
    result = place(a, fields, refs, body)
    require(result == code, 'placed bytes')
    for off in range(len(result)):
        bad = bytearray(result)
        bad[off] ^= 1
        require(not byte_progress.compare(bad, code, [])['raw_equal'], 'one-bit mutation')
    for i in range(len(fields)):
        bad = list(refs)
        bad[i] += 1
        require(place(a, fields, bad, body) != code, 'shifted reference')
        require(not byte_progress.compare(body, code, fields[:i] + fields[i+1:])
                ['relocation_qualified'], 'omitted relocation')
    for dest, other in ((TABLE, sibling.TABLES[sibling.RANGE]), (CELL, sibling.CELL[sibling.RANGE]),
                        (STAGE, sibling.STAGE[sibling.CALL])):
        if dest in refs:
            bad = place(a, fields, [other if x == dest else x for x in refs], body)
            require(bad != code and byte_progress.compare(body, bad, fields)['relocation_qualified'],
                    'crossed task passed placement')
    row['placed_sha256'] = digest(result)
    row['source_body_sha256'] = digest(result)
    return result


def control(path, row, code, target):
    f, _ = factory(path)
    obj, _, sec, pos, n = f
    raw, mask = obj.body(sec, pos, n)
    fields = row['relocations']
    require(mask == tuple((r['offset'], 4) for r in fields), 'control mask')
    diff = byte_progress.compare(raw, code, fields)
    require(diff['non_relocation_difference_offsets'] == [657] and
            raw[657] == 0x8b and code[657] == 0x8d, 'eight-unit passing mode')
    frame = obj.frame(sec, pos)
    require(frame['sites'][8] == (661, 32, 695, 1) and
            target.frame(POINT)['sites'][8] == (656, 37, 695, 1), 'io error cleanup site')
    return dict(sha256=digest(raw), sites=frame['sites'], **diff)


def compare(directory, image, target):
    spawn, objects = factory(directory / '2')
    table, data, tasks = task_table(spawn, objects, image)
    edges = point_edges(image)
    output = bytearray()
    funcs, rows, other = {POINT: spawn}, [], {}
    for a, n, count in [(POINT, 747, 21), (CELL, 209, 10)]:
        f = funcs[a]
        row, body, code = measure(f, a, image, target)
        require(len(body) == n and len(row['relocations']) == count, 'extent or field count')
        children = local_calls(a, f, objects, row['relocations'], edges[a], image)
        funcs.update(children)
        if a == POINT:
            row['eight_units'] = control(directory / '8', row, code, target)
        row['source_offset'] = len(output)
        output.extend(validate(a, row, body, code, edges[a]))
        rows.append(row)
    for a in (READER, sibling.HANDLE, sibling.ERROR, STAGE, sibling.TRAILER):
        child = funcs[a]
        raw, _ = child[0].body(*child[2:])
        other[hex(a)] = dict(symbol=name(child[1][0]), object_size=len(raw),
                             object_sha256=digest(raw), target_size=image.fdes[a]-a,
                             target_sha256=digest(target_body(image, a)))
    witnesses = []
    for a, f in [(DEALLOC, tasks[DEALLOC]), (0x2b2d620, tasks[0x2b2d620]),
                 (sibling.HANDLE, funcs[sibling.HANDLE]), (READER, funcs[READER])]:
        r, raw, code = sibling.measure(f, a, image, target)
        witnesses.append(r)
        if a == DEALLOC:
            obj, _, sec, pos, _ = f
            k, idx, add = obj.relocations(sec)[pos + 8]
            require((k, add) == (4, -4) and resolve(obj, idx, objects) == funcs[CELL] and
                    direct(image, a, CELL, 1) == [a+7], 'deallocator Cell')
        if a == sibling.HANDLE:
            # The two order-sensitive specializations must match the handle destructor.
            def arcs(fn, offs):
                owner, _, s, v, _ = fn
                return [owner.text(owner.syms[owner.relocations(s)[v+i][1]][0]) for i in offs]
            require(arcs(f, (23, 38)) == arcs(spawn, (475, 497)) and
                    [rel32(code, a, i) for i in (23, 38)] == [edges[POINT][6], edges[POINT][7]],
                    'handle Arc binding order')
    doc = dict(sha256=SHA, caller=caller(image), resume=check_plt(image),
               records=rows, table=table, witnesses=witnesses, helpers=other)
    return doc, bytes(output), data


def encoded(obj):
    return (json.dumps(obj, indent=2, sort_keys=True) + '\n').encode()


def shard(doc):
    p = 'research/work-items/' + HERE.name + '/'
    common = dict(component='storage', dependency='vendored-crates', target='node115',
                  evidence=p + 'records.json')
    # The current registry has both text FDEs. Place them in their existing
    # rows using code.bin. Only the separately recovered table is new.
    require([r['start'] for r in doc['records']] == [POINT, CELL], 'code order')
    digest = doc['table']['sha256']
    table = dict(**common, id=f'node115-storage-point-table-{TABLE:x}', address=TABLE,
                 size=80, section='.data.rel.ro', label='Tokio point archive task vtable',
                 source_kind='Tokio 1.53.1 ThinLTO input section and seven bound callback roles',
                 boundary_basis='Complete PC32-referenced compiler table selected by point poll',
                 target_body_sha256=digest,
                 source=dict(path=p + 'table.bin', encoding='binary', offset=0, length=80,
                             body_sha256=digest),
                 relocations=dict(path=common['evidence'], pointer=['table', 'relocations']))
    return dict(schema_version=1, windows=[], data_windows=[table])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('build', type=Path, nargs=2)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    first, second = args.build
    require(not first.samefile(second), 'two builds required')
    image, target = readers.Image(), unwind.load_target()
    require(digest(image.data) == readers.SHA == SHA, 'node #115')
    doc, code, table = compare(first, image, target)
    require((doc, code, table) == compare(second, image, target), 'rebuild mismatch')
    outputs = [(HERE / 'records.json', encoded(doc)), (HERE / 'code.bin', code),
               (HERE / 'table.bin', table), (HERE / 'disassembly.log', disassembly(image)),
               (HERE.parents[1] / 'data-windows/storage-point-spawn.json', encoded(shard(doc)))]
    print('RE-009 #3910 Linux x86-64 node #115', SHA)
    for path, content in outputs:
        if args.write:
            path.write_bytes(content)
        require(path.read_bytes() == content, str(path))
        print(path.name, digest(content))
    print('start end size raw unmasked fields placed FDE CIE LSDA sites')
    for r in doc['records']:
        print(hex(r['start']), hex(r['end']), r['bytes'], r['raw_equal_bytes'],
              r['equal_non_relocation_bytes'], len(r['relocations']), r['bytes'],
              hex(r['fde']), hex(r['cie']), hex(r['lsda']), len(r['sites']))
    print('0x6449510 raw 80/80, RELATIVE 7/7, offsets 1056 32 48')
    print('callback target size object-size role')
    for r in doc['table']['slots']:
        print(hex(r['target']), r['target_size'], r['object_size'], r['role'])
    for a, h in doc['helpers'].items():
        print('helper', a, h['target_size'], h['object_size'])
    print('PASS two builds, caller, point lookup, handle Arc ordering, deallocator, FDE and LSDA')
    print('PASS 956 one-bit mutations, 31 omitted and 31 shifted fields, crossed table/Cell/Stage')
    print('PASS 7 shifted callbacks, 3 task offsets, 8 CGUs +657 mov vs lea and exception site 8')


if __name__ == '__main__':
    main()
