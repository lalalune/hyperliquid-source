"""RE-011 #3922. Follow Tokio task tables into join release and completion. MIT."""
import argparse
import io
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-011-i3922-simulation-spawn'))
from spawn import (CALL, EST, RANGE, CELL, STAGE, TABLES, SLOTS, FREE, RESUME, PANIC,
                   GOT, byte_progress, check_plt, closure, digest, direct, local, name,
                   readers, registry, require, table, unwind)

BIN, DOC = HERE / 'release.bin', HERE / 'records.json'
DONE = {CALL: 0x2b387e0, EST: 0x2b33200}
CANCEL = {CALL: 0x2b32450, EST: 0x2b31bc0}
OUTPUT = {CALL: 0x2aa7cc0, EST: 0x2ab9db0}
POLL_SITE = {CALL: 0x2b21a1c, EST: 0x2b2a559}
ASSERT, DESTROY, GUARD = 0x64df730, 0x5cdf410, 0x64e18e0
COPY, REGISTER = 0x64df508, 0x64e0510
CLEAN = [0x64dfe88, 0x64dfe90, -0x460, -0x458, FREE]
SLOTS_GOT = {
    0x64dfe80: (0x5cdb250, 'tokio::runtime::task::harness::can_read_output'),
    **GOT, ASSERT: (0x1680e60, 'core::panicking::panic'),
    REGISTER: (0x5ca0d20, 'std::sys::thread_local::destructors::linux_like::register'),
    GUARD: (0x5cf6e20, '<tokio::runtime::task::core::TaskIdGuard as core::ops::drop::Drop>::drop'),
    0x64dfe88: (0x5bb19f0, '__rustc::__rust_panic_cleanup'),
    0x64dfe90: (0x6500090, 'std::panicking::panic_count::GLOBAL_PANIC_COUNT'),
    0x64df6c8: (0x1689420, '<usize as core::fmt::Display>::fmt'),
}


def edges(root, a):
    cell = CELL[root]
    drop = [cell, FREE, 0x94cff5, 0x64c5f20, ASSERT, FREE, RESUME]
    if a == SLOTS[root][5]:
        return drop
    if a == SLOTS[root][6]:
        return [CANCEL[root], DONE[root], *drop]
    stage = STAGE[root]
    swap = [DESTROY, REGISTER, stage, COPY, DESTROY, REGISTER]
    if a == CANCEL[root]:
        return [-0x1130, *swap, *swap, stage, stage, COPY, GUARD, RESUME, PANIC,
                COPY, GUARD, *CLEAN[:-1], PANIC]
    if a == SLOTS[root][3]:
        copy = [COPY] if root == CALL else []
        return [0x64dfe80, COPY, *copy, FREE, OUTPUT[root], *copy, 0x6068d2, 0x644a460,
                0x64df6b8, FREE, *copy, RESUME, stage, RESUME, PANIC]
    if a == SLOTS[root][4]:
        return [-0x1130, 0x94cfc6, 0x64c5f08, ASSERT, *swap, 0x94cff5, 0x64c5f20,
                ASSERT, cell, FREE, stage, RESUME, FREE, RESUME, COPY, GUARD, *CLEAN, PANIC]
    require(a == DONE[root], 'unexpected role')
    return [-0x1130, 0x94cf2b, 0x64c5e90, ASSERT, 0x94cf06, 0x64c5e78, ASSERT,
            *swap, cell, FREE, 0x64df6c8, 0x43507c, 0x64c5ea8, 0x64df6b8, 0x94d9c5,
            0x64c6970, 0x64df6b8, 0x64c5ed8, 0x94cf78, 0x64c5ec0, 0x94cf4e, ASSERT,
            stage, FREE, RESUME, COPY, GUARD, PANIC, *CLEAN]


def constant(objects, obj, index, sym, dst, image):
    # Follow the import into the defining Tokio CGU, then its filename relocation.
    s, v = obj.syms[index][2:4]
    if s:
        o, size = obj, len(obj.section(s)) - v
    else:
        (o, s, v, size), = [(o, s, v, n) for o in objects for key, _, s, v, n in o.syms
                             if s and o.text(key) == sym]
    data = o.section(s)[v:v+size]
    section = '.rodata' if dst < 0x1000000 else '.data.rel.ro'
    require(size and data == image.read(dst, size, section), 'constant mismatch')
    result = dict(hex=data.hex())
    if section == '.data.rel.ro':
        require(size == 24 and data[:8] == bytes(8), 'panic location')
        length, line, col = struct.unpack_from('<QII', data, 8)
        k, idx, add = o.relocations(s)[v]
        sh, base = o.syms[idx][2:4]
        path = o.section(sh)[base+add:base+add+length]
        va = image.relative[dst]
        require(k == 1 and path == image.read(va, length, '.rodata'), 'source path')
        result.update(path=path.decode(), va=va, line=line, column=col)
    return result


def module(folder):
    path, = folder.glob('probe.probe.*.rcgu.o')
    return unwind.Object(path.read_bytes())


def callbacks(o, root, image):
    ns, s, p, length = next(f for f in o.functions() if 'spawn_blocking' in f[0][0]
                             and closure(root) in name(f[0][0]))
    off = 205 if root == RANGE else 378 if length == 952 else 187
    k, idx, add = o.relocations(s)[p+off]
    sec, val = o.syms[idx][2:4]
    require(k == 2 and add == -4 and val == 0, 'shim table')
    record = table(o, sec, root, image, {})
    record.update(shim=name(ns[0]), shim_size=length, table_field=off)
    funcs = {a: local(o, o.relocations(sec)[j*8][1]) for j, a in enumerate(SLOTS[root])}
    if root != RANGE and length != 952:
        shutdown = funcs[SLOTS[root][6]]
        k, idx, add = o.relocations(shutdown[2])[shutdown[3]+107]
        require(k == 4 and add == -4, 'shutdown tail call')
        funcs[DONE[root]] = local(o, idx)
        k, idx, add = o.relocations(shutdown[2])[shutdown[3]+92]
        require(k == 4 and add == -4, 'shutdown cancel')
        funcs[CANCEL[root]] = local(o, idx)
    return record, funcs


def bind(o, sec, root, a, objects, image, constants, helpers):
    fields = []
    for (off, (k, idx, add)), dst in zip(sorted(o.relocations(sec).items()), edges(root, a), strict=True):
        sym = o.text(o.syms[idx][0])
        label = name(sym)
        r = dict(offset=off, kind=k, addend=add, reference=dst)
        require(add == (dst+0x460 if k == 23 else -4), 'addend')
        if k == 22:
            require(dst == -0x1130 and 'tokio::runtime::context::CONTEXT::' in label, 'context')
            r.update(relaxation='gottpoff-ie-le')
        elif k == 23:
            require(dst in (-0x460, -0x458) and 'panic_count::LOCAL_PANIC_COUNT' in label, 'panic TLS')
            r.update(tls_offset=-0x460)
        elif k == 9:
            address, expected = SLOTS_GOT[dst]
            require(label == expected, 'GOT name')
            if address is None:
                require(image.imports[dst] == label, 'import')
            else:
                require(image.relative[dst] == address, 'GOT binding')
            r['got_target'] = address
        elif k == 2 and dst != DESTROY:
            item = constant(objects, o, idx, sym, dst, image)
            require(constants.setdefault(hex(dst), item) == item, 'constant alias')
            label = 'location' if 'path' in item else 'panic text'
        elif dst == DESTROY:
            require(k == 2 and label == 'std::sys::thread_local::native::eager::destroy', 'TLS dtor')
        elif dst == RESUME:
            require(k == 4 and label == '_Unwind_Resume', 'unwind')
        else:
            require(k == 4, 'local edge')
            child = local(o, idx)
            label = name(child[1][0])
            roles = {CELL[root]: '::core::Cell<'}
            if root in DONE:
                roles.update({STAGE[root]: '::core::Stage<', CANCEL[root]: '::cancel_task::<',
                              DONE[root]: '>::complete'})
            if dst == OUTPUT.get(root):
                model = 'Output' if root == CALL else 'Api'
                require(label == f'core::ptr::drop_in_place::<probe::{model}>', 'output type')
            else:
                require(roles[dst] in label and closure(root) in label, 'wrong specialization')
            code = o.body(*child[2:])[0]
            info = dict(symbol=label, object_size=len(code), object_sha256=digest(code),
                        target_size=image.fdes[dst]-dst)
            require(helpers.setdefault(hex(dst), info) == info, 'helper drift')
        r['symbol'] = label
        fields.append(r)
    return fields


def place(a, body, fields):
    out = bytearray(body)
    for f in fields:
        off, dst = f['offset'], f['reference']
        require(out[off:off+4] == bytes(4), 'RELA placeholder')
        if f['kind'] == 22:
            reg = 5 if a in CANCEL.values() else 4  # r13 or r12
            require(out[off-3:off] == bytes((0x4c, 0x8b, 5+8*reg)), 'context load')
            out[off-3:off] = bytes((0x49, 0xc7, 0xc0+reg))
        if f['kind'] not in (22, 23):
            dst += f['addend'] - a - off
        struct.pack_into('<i', out, off, dst)
    return bytes(out)


def compare(directory, image, target):
    rows, witnesses, tables, constants, helpers = [], [], {}, {}, {}
    blob = bytearray()
    base = directory / 'release17'
    control = module(base / 'control')
    for root in (CALL, EST, RANGE):
        folder = base / {RANGE: 'range', CALL: 'call', EST: 'estimate'}[root]
        o = module(folder)
        objects = [unwind.Object(p.read_bytes()) for p in folder.glob('probe.tokio-*.o')]
        elf = ELFFile(io.BytesIO(o.data))
        tables[hex(root)], funcs = callbacks(o, root, image)
        addresses = [SLOTS[root][5]]
        if root != RANGE:
            _, negative = callbacks(control, root, image)
            _, untyped = callbacks(module(base / 'probe'), root, image)
            negative[CANCEL[root]] = untyped[CANCEL[root]]
            addresses.extend([SLOTS[root][6], SLOTS[root][4], DONE[root], CANCEL[root], SLOTS[root][3]])
        for a in addresses:
            reading = a == SLOTS[root][3]
            if reading:
                negative[a] = funcs[a]
                o = module(folder.with_name(folder.name + '-read'))
                elf = ELFFile(io.BytesIO(o.data))
                tables[hex(root)+'-read'], funcs = callbacks(o, root, image)
            _, ns, sec, p, size = funcs[a]
            require(p == 0, 'section offset')
            body = o.body(sec, p, size)[0]
            code = image.read(a, image.fdes[a]-a, '.text')
            have, want = o.frame(sec, p), target.frame(a)
            require(size == len(code) == want['range'], 'extent')
            require(not unwind.differences(have, want) and have['sites'] == want['sites']
                    and have['filters'] == want['filters'], 'unwind')
            require(unwind.differences(dict(have, range=size-1), want) == ['range'], 'short frame')
            lsda = elf.get_section_by_name('.gcc_except_table.' + ns[0]).data()
            require(lsda == image.read(want['lsda_va'], len(lsda), '.gcc_except_table'), 'LSDA')
            group = 'reader' if reading else 'normal'
            fields = bind(o, sec, root, a, objects, image, constants, helpers.setdefault(group, {}))
            stats = byte_progress.compare(body, code, fields)
            require(stats['relocation_qualified'] and place(a, body, fields) == code, 'placement')
            require(not byte_progress.compare(body, code, fields[:-1])['relocation_qualified'], 'missing field')
            require(not byte_progress.compare(body, bytes([code[0]^1])+code[1:], fields)
                    ['relocation_qualified'], 'opcode')
            row = dict(start=a, end=a+size, root=root, symbol=name(ns[0]),
                       target_body_sha256=digest(code), source_body_sha256=digest(body),
                       fde=want['fde'], cie=want['cie_va'], cfa=want['cfa'].hex(),
                       lsda=want['lsda_va'], lsda_hex=lsda.hex(), sites=want['sites'],
                       filters=want['filters'], relocations=fields, **stats)
            if a in SLOTS[root][5:]:
                witnesses.append(row)
                continue
            alt = negative[a]
            expected = {DONE[root]: 874, SLOTS[root][4]: 646, CANCEL[root]: 547,
                        SLOTS[root][3]: 241 if root == CALL else 344}
            require(alt[-1] == expected[a], 'negative build')
            row.update(control_size=alt[-1], control_sha256=digest(alt[0].body(*alt[2:])[0]))
            if a == DONE[root]:
                site, = direct(image, SLOTS[root][0], a, 1)
                require(site == POLL_SITE[root], 'poll site')
                row.update(poll_site=site, shutdown_tail=SLOTS[root][6]+106)
            elif a == CANCEL[root]:
                poll, = direct(image, SLOTS[root][0], a, 1)
                shutdown, = direct(image, SLOTS[root][6], a, 1)
                require((poll, shutdown) == (POLL_SITE[root]-8, SLOTS[root][6]+91), 'cancel sites')
                row.update(poll_site=poll, shutdown_call=shutdown)
            else:
                row.update(table_slot=TABLES[root]+(24 if reading else 32))
            other = EST if root == CALL else CALL
            if reading:
                addresses_to_swap = (STAGE[root], OUTPUT[root])
            elif a == CANCEL[root]:
                addresses_to_swap = (STAGE[root], -0x1130)
            else:
                addresses_to_swap = (STAGE[root], CELL[root], -0x1130)
            for dst in addresses_to_swap:
                bad = {STAGE[root]: STAGE[other], CELL[root]: CELL[other],
                       OUTPUT[root]: OUTPUT[other], -0x1130: -0x1120}[dst]
                crossed = [dict(r, reference=bad) if r['reference'] == dst else r for r in fields]
                wrong = place(a, body, crossed)
                require(wrong != code and byte_progress.compare(body, wrong, fields)['relocation_qualified'],
                        'masked redirect')
            if not reading:
                tls = fields[0]['offset']
                wrong = bytearray(code)
                wrong[tls-1] ^= 1
                require(byte_progress.relaxation_bytes(body, wrong, tls, 22, 'gottpoff-ie-le') is None,
                        'TLS register')
                wrong = bytearray(code)
                first = next(r for r in fields if r['kind'] == 23)
                wrong[first['offset']] ^= 1
                try:
                    byte_progress.compare(body, wrong, fields)
                except ValueError as e:
                    require(str(e) == 'Invalid TPOFF32 displacement', 'unexpected TLS error')
                else:
                    raise ValueError('panic TLS accepted')
            if root == EST and a in (DONE[root], SLOTS[root][4]):
                twin, = [r for r in rows if r['bytes'] == size]
                row['source_offset'] = twin['source_offset']
                require(blob[row['source_offset']:row['source_offset']+size] == body, 'compiler twins')
            else:
                row['source_offset'] = len(blob)
                blob.extend(body)
            rows.append(row)
    return dict(sha256=readers.SHA, records=rows, witnesses=witnesses, tables=tables,
                constants=constants, helpers=helpers, resume=check_plt(image)), bytes(blob)


def register(rows):
    source, proof = [str(p.relative_to(Path.cwd())) for p in (BIN, DOC)]
    existing = registry.load()['windows']
    windows = []
    for j, r in enumerate(rows):
        a = r['start']
        ident = f'node115-i3922-release-{a:x}'
        for w in existing:
            if w['target'] == 'node115' and w['start'] < r['end'] and a < w['end']:
                require(w['id'] == ident and w['source']['body_sha256'] == r['source_body_sha256'],
                        f"overlap {w['id']}")
        method = 'eth_call' if r['root'] == CALL else 'eth_estimateGas'
        root = r['root']
        role = {DONE[root]: 'complete', CANCEL[root]: 'cancel_task',
                SLOTS[root][4]: 'drop_join_handle_slow', SLOTS[root][3]: 'try_read_output'}[a]
        windows.append(dict(id=ident, component='evm-rpc', dependency='vendored-crates',
                            target='node115', start=a, end=r['end'], label=f'Tokio {role} for {method}',
                            target_body_sha256=r['target_body_sha256'],
                            source=dict(path=source, encoding='binary', offset=r['source_offset'],
                                        body_sha256=r['source_body_sha256']),
                            source_kind='Tokio 1.53.1 ThinLTO unplaced compiler object',
                            boundary_basis='Whole #115 FDE, CFA, LSDA, task table and TLS in release.py',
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
    print('start end bytes raw non-reloc fields LSDA-rows control source-sha256')
    for group in ('records', 'witnesses'):
        print(group)
        for r in doc[group]:
            print(hex(r['start']), hex(r['end']), r['bytes'], r['raw_equal_bytes'],
                  r['equal_non_relocation_bytes'], len(r['relocations']), len(r['sites']),
                  r.get('control_size', '-'), r['source_body_sha256'])
    for group, helpers in doc['helpers'].items():
        for a, h in helpers.items():
            print('helper', group, a, h['target_size'], h['object_size'])
    print('two builds agree, six distinct bodies, target-informed placement agrees')
    print('rejected: shortened frame, opcode, missing field, stage/cell/output swaps, TLS base/register/panic offset')
    if args.register:
        register(doc['records'])
