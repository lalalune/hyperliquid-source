"""Check the two blocking task constructors and the distinct result paths they select."""
from contextlib import ExitStack
import json
from pathlib import Path
import struct
import sys

import capstone as cs
from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'research/work-items/RE-002-h1-reader-import')
from reader import SHA, bindings, unwind, compare, constant, digest, frames, inspect, read, relocations, slots, text

HERE = Path(__file__).resolve().parent
PAIR = {'discard': (0x2b3b3e0, 0x2b428ab, 0x644a140, 0x2b2b3f0, 0x2aae3b0, 0x2aad5d0),
        'make': (0x2b3d250, 0x2b420da, 0x6449740, 0x2b27960, 0x2aaf040, 0x2aade80)}
NAME = '_ZN5tokio7runtime8blocking4pool14spawn_blocking17h'
DIS = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
DIS.detail = True


def caller(site, a):
    start = 0x2b41b70
    raw = read(start, frames[start]['end']-start, '.text')
    ins = [i for i in DIS.disasm(raw, start) if site-19 <= i.address <= site]
    x, = [i for i in ins if i.mnemonic == 'lea' and i.op_str.startswith('rsi, [rip')]
    addr = x.address+x.size+x.operands[1].mem.disp
    assert addr == 0x6447158 and read(slots[addr], 14) == b'base/src/lu.rs'
    assert struct.unpack('<QII', read(addr+8, 16)) == (14, 116, 5)
    assert ins[-1].address == site and ins[-1].mnemonic == 'call' and ins[-1].operands[0].imm == a
    return dict(frame=frames[start], site=site, setup=x.address, code=read(x.address, site+5-x.address).hex())


def local(elf, symbol):
    sym, = elf.get_section_by_name('.symtab').get_symbol_by_name(
        symbol.removeprefix('.text.').removeprefix('unlikely.'))
    return elf, sym


def tls_method(elf, sym, addr):
    sec, body, fields = text(elf, sym)
    n = frames[addr]['end'] - addr
    target = read(addr, n, '.text')
    assert len(body) == n
    for f in fields:
        i, k = f['offset'], f['kind']
        assert body[i:i+4] == bytes(4)
        value = struct.unpack_from('<i', target, i)[0]
        if k == 22:
            assert 'context7CONTEXT' in f['symbol'] and f['addend'] == -4 and value == -0x1130
            f.update(relaxation='gottpoff-ie-le', destination=value)
        elif k == 23:
            assert 'LOCAL_PANIC_COUNT' in f['symbol'] and value == -0x460 + f['addend']
            f.update(tls_offset=-0x460, destination=value)
        else:
            assert k in (2, 4, 9)
            f.update(bindings(addr, target, [f])[0])
    result = compare(body, target, fields)
    assert result['relocation_qualified']
    assert not compare(body, bytes([target[0]^1])+target[1:], fields)['relocation_qualified']
    try:
        assert not compare(body, read(addr+1, n), fields)['relocation_qualified']
    except ValueError as error:
        assert 'Relaxation bytes differ' in str(error)
    frame = frames[addr]
    p = frame['fde']
    raw = read(p, int.from_bytes(read(p, 4), 'little')+4, '.eh_frame')
    cfi, lsda = unwind(elf, sec, n)
    assert raw[16] == 4 and cfi.rstrip(b'\0') == raw[21:].rstrip(b'\0')
    assert lsda == read(frame['lsda'], len(lsda))
    return dict(result, relocations=fields, frame=frame, object_cfi=cfi.hex(),
                target_cfi=raw[21:].hex(), lsda=lsda.hex(), target_body_sha256=digest(target))


def methods(elf, name, table, mode):
    raw = elf.get_section_by_name(name).data()
    assert len(raw) == 80 and raw[56:] == read(table+56, 24) == struct.pack('<QQQ', 88, 32, 48)
    refs = list(relocations(elf, name))
    assert [f['offset'] for f in refs] == list(range(0, 56, 8))
    for f in refs:
        assert f['kind'] == 1 and f['addend'] == 0
        addr = slots[table+f['offset']]
        obj = local(elf, f['symbol'])
        _, b, fields = text(*obj)
        n = frames[addr]['end']-addr
        f.update(target=addr, source_length=len(b), target_length=n, body_sha256=digest(b))
        if mode == 'split':
            if f['offset'] in (0, 32):
                check = tls_method(*obj, addr)
            else:
                _, check = inspect(*obj, addr)
            assert check['relocation_qualified']
            f.update(check)
        elif len(b) == n:
            result = compare(b, read(addr, n, '.text'), fields)
            assert result['relocation_qualified']
            f.update(result, fields=fields)
    expected = list(range(0, 56, 8)) if mode == 'split' else [8, 16, 40, 48]
    assert [f['offset'] for f in refs if f.get('relocation_qualified')] == expected
    return refs


def measure(d, mode):
    records, bodies = {}, set()
    with ExitStack() as stack:
        roots = []
        pattern = 'driver.blocking.*rcgu.o.rcgu.o' if mode == 'split' else '*.o'
        for path in sorted((d/mode).glob(pattern)):
            elf = ELFFile(stack.enter_context(path.open('rb')))
            for sym in elf.get_section_by_name('.symtab').iter_symbols():
                if sym.name.startswith(NAME) and sym['st_size']:
                    roots.append((elf, sym))
        assert len(roots) == 2
        if mode == 'partition':
            sizes = [s['st_size'] for _, s in roots]
            assert sizes == [453,453]
            return [dict(symbol=s.name, length=s['st_size'], sha256=digest(text(e,s)[1]))
                    for e,s in roots], None
        for elf, sym in roots:
            _, b, fields = text(elf, sym)
            by = {f['offset']: f['symbol'] for f in fields}
            role, = [name for name in PAIR if 'blocking_probe..'+name+'..' in by[709]]
            a, site, table, poll, cell, stage = PAIR[role]
            body, r = inspect(elf, sym, a)
            assert len(b) == 743 and b == body and role not in records
            bodies.add(body)
            records[role] = dict(r, role=role, source_offset=0)
            if mode == 'implicit':
                assert r['non_relocation_difference_offsets'] == [653] and b[653] == 0x8b
                continue
            assert b[653] == 0x8d and r['relocation_qualified'] and len(fields) == 22
            f = {x['offset']: x for x in r['relocations']}
            assert f[185]['destination'] == hex(table) and slots[table] == poll
            assert f[413]['relative'] == '0x5cf5100' and 'spawn_task' in by[413]
            msg = constant(elf, by[554])
            assert msg and msg == read(int(f[554]['destination'],16), len(msg), '.rodata')
            helpers = {}
            for i, addr in [(658,0x2ab0780), (709,cell), (719,0x2ab55b0)]:
                assert f[i]['destination'] == hex(addr)
                _, h = inspect(*local(elf, by[i]), addr)
                helpers[hex(addr)] = h
                if i == 658 and mode != 'split':
                    assert h['source_length'] == 173 and h['extent_mismatch']
                else:
                    assert h['relocation_qualified']
            edges = [x for x in helpers[hex(cell)]['relocations'] if x['offset'] in (37,108)]
            assert len(edges) == 2 and all(x['destination'] == hex(stage) for x in edges)
            _, child = inspect(*local(elf, edges[0]['symbol']), stage)
            if mode == 'split':
                assert child['relocation_qualified']
                assert edges[0]['symbol'] == edges[1]['symbol']
                for row, count in [(child, 3), (helpers['0x2ab0780'], 4)]:
                    assert [x.get('relative') for x in row['relocations']] == ['0x635de30']*count+[None]
                    assert row['relocations'][-1]['destination'] == '0x63f0a50'
            else:
                assert child['extent_mismatch']
            entries = methods(elf, by[185], table, mode)
            if mode == 'split':
                # Field-only equality cannot rule out a swapped destructor.
                destinations = {by[709]: hex(cell), edges[0]['symbol']: hex(stage)}
                counts = []
                for entry in entries:
                    refs = [x for x in entry['relocations']
                            if x['symbol'] in destinations or x['destination'] in destinations.values()]
                    assert all(destinations[x['symbol']] == x['destination'] for x in refs)
                    counts.append(len(refs))
                assert counts == [4, 0, 1, 1, 3, 1, 1]
                expected = ((0x2b32cf0, 0x2b39820, 0x2aaf7d0) if role == 'discard'
                            else (0x2b32ae0, 0x2b36dd0, 0x2ab09a0))
                nested = {}
                for idx in (0, 6):
                    calls = [x for x in entries[idx]['relocations']
                             if x['kind'] == 4 and x['symbol'] not in destinations
                             and x['symbol'] != '_Unwind_Resume']
                    assert [int(x['destination'], 16) for x in calls] == list(expected[:3 if idx == 0 else 2])
                    for x in calls:
                        dst = int(x['destination'], 16)
                        if idx == 6:
                            assert nested[hex(dst)]['symbol'] == x['symbol']
                            continue
                        obj = local(elf, x['symbol'])
                        check = tls_method(*obj, dst)
                        nested[hex(dst)] = dict(check, symbol=x['symbol'],
                                                source_body_sha256=digest(text(*obj)[1]))
                records[role]['nested'] = nested
            records[role].update(caller=caller(site, a), message=msg.hex(), helpers=helpers,
                                 stage=child, task_table=entries)
    body, = bodies
    return [records[k] for k in PAIR], body


def emit(name, data):
    if sys.argv[1:] == ['--write']:
        (HERE/name).write_bytes(data)
    else:
        assert not sys.argv[1:] and (HERE/name).read_bytes() == data


def main():
    print('Linux x86-64 #115', SHA)
    out = dict(target_sha256=SHA, lock=digest((HERE/'Cargo.lock').read_bytes()))
    worker = Path('research/work-items/RE-001-foundation-discard-2b2b3f0/worker.rs')
    out['worker'] = digest(worker.read_bytes())
    driver = Path('research/work-items/RE-001-node115-foundation-blocking-handoff/driver.rs')
    out['driver'] = digest(driver.read_bytes())
    for mode in ('split', 'retain', 'implicit', 'partition'):
        results = []
        for run in ('a', 'b'):
            d = Path('work/blocking-115')/run
            assert digest((d/'Cargo.lock').read_bytes()) == out['lock']
            assert digest((d/'src/lib.rs').read_bytes()) == out['worker']
            results.append(measure(d, mode))
        if mode == "split":
            # The promoted destructor has a module-specific LLVM suffix. Resolve
            # it before comparison and retain both spellings in the report.
            names = []
            for rows, _ in results:
                for row in rows:
                    helper = row["helpers"]["0x2ab0780"]
                    name = helper["symbol"]
                    base, suffix = name.rsplit(".llvm.", 1)
                    assert suffix.isdecimal() and "std..io..error..Error" in base
                    edge, = [x for x in row["relocations"] if x["offset"] == 658]
                    assert edge["symbol"] == name
                    edge["symbol"] = helper["symbol"] = base
                    names.append(name)
            out["promoted_error_symbols"] = names
        assert results[0] == results[1]
        rows, b = results[0]
        out['records' if mode == 'split' else mode] = rows
        print(mode, 'two builds')
        if mode == 'partition':
            print('root lengths', [r['length'] for r in rows])
            continue
        if mode == 'split':
            code = b
        elif mode == 'retain':
            assert b == code
        else:
            assert [i for i,(x,y) in enumerate(zip(b,code)) if x!=y] == [653]
        for r in rows:
            print(hex(r['start']), r['role'], r['raw_equal_bytes'], r['equal_non_relocation_bytes'],
                  r['non_relocation_difference_offsets'])
            for key, sub in r.get('nested', {}).items():
                print('nested', key, sub['bytes'], sub['raw_equal_bytes'], sub['relocation_qualified'])
            for f in r.get('task_table', []):
                print(f['offset'], hex(f['target']), f['source_length'], f['target_length'],
                      f.get('relocation_qualified'))
    out['bodies_sha256'] = digest(code)
    emit('bodies.bin', code)
    emit('records.json', (json.dumps(out, indent=1)+'\n').encode())


if __name__ == '__main__':
    main()
