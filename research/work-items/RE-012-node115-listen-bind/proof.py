"""Static #115 NodePort bind, retry cancellation and timer comparison."""
import argparse
import json
from pathlib import Path
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
PRIOR = HERE.parent / 'RE-012-node115-listener-retry'
sys.path.insert(0, str(HERE.parent / 'RE-012-node115-registry-keys'))
from replay import SHA256, Units, compare, displacement, image, require, row, sha, stable

BIND = (0x2a64130, 0x2b905a0)
INLINE = (0x2a90a50, 0x2c7f360)
CANCEL = (0x2ab0370, 0x2c96930, 0x5a4b7b0)
ERROR = (0x2ab0780, 0x2c96c90, 0x5a4b8f0)
TIMER = (0x2abc7e0, 0x2ca0790, 0x5a52490)
SLEEP = (0x2a9e950, 0x2c8b730, 0x5a423a0)
WAIT = (0x2ac0e00, 0x2ca4700, 0x5a55e70)
OUTER, INNER, DROP = 0x5a2f550, 0x5a2f760, 0x5a52790
TABLE, LOCATION = 0x938f54, 0x64b8130
A, B, FREE, ABORT, UNWIND = 0x64dfdc8, 0x64dfdb8, 0x64df4a0, 0x64df4c0, 0x63f0a50
GOT = {
    A: ('9drop_slow', 0x5ce8da0), B: ('9drop_slow', 0x5ce86d0),
    FREE: ('_rjem_sdallocx', 0x635de30), ABORT: ('panic_in_cleanup', 0x1680cab),
    0x64e1360: ('34panic_const_async_fn_resumed_panic', 0x1681e80),
    0x64e1368: ('28panic_const_async_fn_resumed', 0x1681e60),
}
EDGES = {
    OUTER: [TABLE, INNER, A, B, TIMER[2], LOCATION, 0x64e1360, LOCATION, 0x64e1368,
            TIMER[2], ABORT, UNWIND, WAIT[2], UNWIND, ABORT],
    DROP: [A, B, TIMER[2], TIMER[2], UNWIND, ABORT],
}
for i in range(3):
    if i:
        EDGES[CANCEL[i]] = [A, ERROR[i], B, TIMER[i], FREE, TIMER[i], ABORT, ABORT, FREE, UNWIND]
    for address in (SLEEP[i], WAIT[i]):
        EDGES[address] = [A, B, TIMER[i], TIMER[i], UNWIND, ABORT]


def native(im):
    prior = runpy.run_path(str(PRIOR/'replay.py'))['evidence'](im)
    saved = json.loads((PRIOR/'records.json').read_text())
    for key in ('target_sha256', 'functions', 'calls', 'tables', 'locations', 'data'):
        require(json.loads(json.dumps(prior[key])) == saved[key], 'original bind trace '+key)
    info = dict(prior_sha256=sha((PRIOR/'records.json').read_bytes()), references=[], spans=[],
                calls=[], ports=[])
    for pc, opcode, dest in [
        (0x2a64194, '8b05', 0x64f01d8), (0x2b90604, '8b05', 0x64f01d8),
        (0x5a5e409, '8b05', 0x64f01d8), (0x2a6446d, '488d05', 0x64f01c0),
        (0x2b908dd, '488d05', 0x64f01c0), (0x5a5e977, '488d05', 0x64f01c0),
        (0x2a64480, '488d3d', 0x64f01d8), (0x2b908f0, '488d3d', 0x64f01d8),
        (0x5a5e996, '488d3d', 0x64f01d8), (0x2a641aa, '488d05', 0x456b70),
        (0x2b9061a, '488d05', 0x456b70), (0x5a5e42c, '488d05', 0x456b70),
        (0x5a5e5c0, '488d0d', 0x9394e8),
    ]:
        prefix = bytes.fromhex(opcode)
        ins = im.read(pc, len(prefix)+4)
        require(ins.startswith(prefix) and displacement(pc, ins, len(prefix)) == dest, 'RIP reference')
        info['references'].append(dict(pc=pc, instruction=ins.hex(), address=dest, caller=im.fde(pc)))
    for pc, init in [(0x2a64194, 0x2a6446d), (0x2b90604, 0x2b908dd), (0x5a5e409, 0x5a5e977)]:
        code = im.read(pc, 14)
        require(code[6:10].hex() == '85c00f85' and displacement(pc, code, 10) == init,
                'argument cache slow path')
        info['spans'].append(dict(pc=pc, data=code.hex()))
    require(im.relative()[0x64f01c0] == 0x1568de0, 'argument cache initializer')
    start, end = im.exact_fde(0x1568de0)
    info['initializer'] = dict(start=start, end=end, sha256=sha(im.read(start, end-start)))
    for destination, sites in {
        0x5c87d50: [0x2a6449f, 0x2b9090f, 0x5a5e9b8],
        CANCEL[2]: [0x5a5ec54, 0x5a5ecc3, 0x5a5ed81, 0x5a5f24a],
        SLEEP[0]: [0x2a90dde], SLEEP[1]: [0x2c7f6ee], SLEEP[2]: [0x5a2fa59],
        WAIT[0]: [0x2a90deb], WAIT[1]: [0x2c7f6fb], WAIT[2]: [0x5a2f647, 0x5a607e8],
        DROP: [0x5a5ed9c, 0x5a607f4], OUTER: [0x5a5edb5], INNER: [0x5a2f59e, 0x5a5fd20],
        0x5cf2150: [0x5a2f8f0], 0x5cf2d30: [0x5a2f980],
    }.items():
        for pc in sites:
            op = im.read(pc, 6)
            if op[0] == 0xe8:
                op = op[:5]
                slot, dest = None, displacement(pc, op, 1)
            else:
                require(op[:2].hex() == 'ff15', 'indirect call')
                slot = displacement(pc, op, 2)
                dest = im.relative()[slot]
            require(dest == destination, f'call at {pc:#x}')
            info['calls'].append(dict(pc=pc, source=im.fde(pc), instruction=op.hex(), slot=slot,
                                      destination=im.exact_fde(dest)))
    port_load = '488d8bf600000080bbf000000000488d930c010000480f45ca0fb709'
    for pc, data in [
        (0x2a649f1, port_load), (0x2b90e53, port_load),
        (0x5a5e5c7, '486304814801c8ffe0'),
        (0x5a5e3ef, 'c78392080000000000006689839608000066c783900800000000'),
        (0x5a5e43a, '48c783c00800001000000048c783c80800000b00000048b80000000000000040488983d0080000'),
        (0x5a5e47b, '48c783f0080000ffffffff'),
        (0x5a5fcec, '0f2805ad519ffa0f118388090000f20f1005ae959ffaf20f118398090000'),
        (0x454ea0, struct.pack('<dd', 1., 1.).hex()), (0x4592b0, struct.pack('<d', 1.).hex()),
        (0x456b70, b'NodePort::listen'.hex()),
    ]:
        require(im.read(pc, len(data)//2).hex() == data, f'operand at {pc:#x}')
        info['spans'].append(dict(pc=pc, data=data))
    table = im.read(0x9394e8, 28)
    info['port_table'] = table.hex()
    for off, port in zip(struct.unpack('<7i', table), [4001, 4002, 4003, 4004, 4005, 3998, 3999]):
        pc = 0x9394e8 + off
        ins = im.read(pc, 4 if pc == 0x5a5e3eb else 9)
        require(ins[:4] == bytes.fromhex('66b8') + struct.pack('<H', port), 'port instruction')
        if len(ins) > 4:
            require(ins[4] == 0xe9 and displacement(pc, ins, 5) == 0x5a5e3ef, 'port join')
        info['ports'].append(dict(pc=pc, data=ins.hex(), port=port))
    return info


def root(u, fragment):
    name, = (name for name in u.all if name.startswith('_ZN') and fragment in name)
    return u.func(None, (name, '', 0, 0, 0))


def paths(main, timer):
    poll = root(main, '8incoming8Listener4bind28')
    obj, _, section, code = poll
    args = [(off, k, a) for off, k, a, sym in obj.rela(section) if 'build_mode9ARGUMENTS' in sym[0]]
    require(args == [(71, 2, 20), (1890, 2, -4), (1912, 2, 20)], 'shared argument cache')
    require(code[69:71].hex() == '8b05' and code[75:79].hex() == '85c00f85'
            and displacement(0, code, 79) == 0x75f, 'first poll cache branch')
    main.child(poll, 1942, '4Once4call')
    (_, k, a, sym), = (rel for rel in obj.rela(section) if rel[0] == 98)
    owner, sec, pos = main.data(obj, sym)
    require((k, a) == (2, -4) and owner.data[sec][pos:pos+16] == b'NodePort::listen'
            and code[114:124] == b'\x48\xb8'+struct.pack('<d', 2.0), 'retry descriptor')
    main.child(poll, 768, '9bind_addr')
    cancel = main.child(poll, 1743, 'AsyncSleepRetry')
    for off in (2242, 2505):
        require(main.child(poll, off, 'AsyncSleepRetry') == cancel, 'retry unwind')
    err = main.child(cancel, 112, 'std..io..error..Error')
    inline = main.child(poll, 1270, '13sleep_seconds28')
    drop = main.child(poll, 2331, 'listener..sleep_seconds')
    wait = main.child(inline, 928, 'listener..wait')
    sleep = main.child(inline, 904, 'tokio..time..sleep..Sleep')
    entry = main.child(cancel, 141, 'tokio..runtime..Timer')
    outer = root(timer, '8listener13sleep_seconds28')
    inner = timer.child(outer, 79, '8listener4wait28')
    wait2 = timer.child(outer, 248, 'listener..wait')
    sleep2 = timer.child(inner, 745, 'tokio..time..sleep..Sleep')
    entry2 = timer.child(outer, 153, 'tokio..runtime..Timer')
    for fn, u, first, second in [(inline, main, 515, 659), (inner, timer, 402, 546)]:
        u.child(fn, first, '4time5sleep5sleep')
        u.child(fn, second, 'Future$GT$4poll')
    require((sleep[3], wait[3], entry[3]) == (sleep2[3], wait2[3], entry2[3]), 'timer roots')
    funcs = {OUTER: (timer, outer), INNER: (timer, inner), DROP: (main, drop)}
    for i in range(3):
        if i < 2:
            funcs[BIND[i]] = main, poll
            funcs[INLINE[i]] = main, inline
        funcs[CANCEL[i]] = main, cancel
        funcs[ERROR[i]] = main, err
        funcs[TIMER[i]] = (main, entry) if i < 2 else (timer, entry2)
        funcs[SLEEP[i]] = (main, sleep) if i < 2 else (timer, sleep2)
        funcs[WAIT[i]] = (main, wait) if i < 2 else (timer, wait2)
    return funcs


def bind(im, group, pc, body, rel, dest):
    off, kind, add, sym = rel
    u, (obj, _, section, _) = group[pc]
    require(add == -4 and displacement(pc, body, off) == dest, f'operand at {pc+off:#x}')
    record = dict(offset=off, symbol=stable(sym[0]), operand=dest)
    if dest in GOT:
        fragment, target = GOT[dest]
        require(kind == 9 and fragment in sym[0] and im.relative()[dest] == target, 'GOT')
        record['callee'] = im.exact_fde(target)
        if dest in (A, B):
            child = u.func(obj, sym)
            require(len(child[3]) == record['callee'][1]-target, 'Arc release extent')
            record['source_sha256'] = sha(child[3])
    elif dest == UNWIND:
        stub = im.read(dest, 6)
        slot = displacement(dest, stub, 2)
        require(kind == 4 and stub[:2].hex() == 'ff25' and
                im.imports[slot] == sym[0] == '_Unwind_Resume', 'unwind PLT')
        record['import_slot'] = slot
    elif dest == TABLE:
        owner, sec, start = u.data(obj, sym)
        require(kind == 2 and owner == obj and not start and len(owner.data[sec]) == 16, 'table')
        native_table = im.read(TABLE, 16)
        addresses = [TABLE+d for d in struct.unpack('<4i', native_table)]
        require(addresses == [0x5a2f571, 0x5a2f60e, 0x5a2f601, 0x5a2f597], 'timer states')
        for i, ((offset, k, a, target), address) in enumerate(zip(owner.rela(sec), addresses, strict=True)):
            require((offset, k, target[1]) == (4*i, 2, section)
                    and pc+target[2]+a-offset == address, 'object table')
        record.update(table=native_table.hex(), addresses=addresses)
    elif dest == LOCATION:
        owner, sec, start = u.data(obj, sym)
        loc = owner.data[sec][start:start+24]
        (offset, k, a, path), = owner.rela(sec)
        child, s, pos = u.data(owner, path)
        length, line, column = struct.unpack_from('<QII', loc, 8)
        source = child.data[s][pos+a:pos+a+length]
        require((kind, offset-start, k) == (2, 0, 1) and source.endswith(b'tcp/listener.rs'), 'source')
        pos = im.relative()[LOCATION]
        require(im.read(pos, 14) == b'base/src/lu.rs' and im.read(LOCATION+8, 16) ==
                struct.pack('<QII', 14, 63, 46), 'original location')
        record.update(source=[source.decode(), line, column], original=['base/src/lu.rs', 63, 46])
    else:
        child = u.func(obj, sym)
        expected = group[dest][1]
        require(kind == 4 and (stable(child[1]), child[3]) == (stable(expected[1]), expected[3]),
                f'child at {pc+off:#x}')
        record.update(callee=im.exact_fde(dest), source_sha256=sha(child[3]))
    return record


def check(im, group, pc, entry):
    _, fn = group[pc]
    body = bytes.fromhex(entry['target'])
    require(entry['comparison']['relocation_qualified'], f'unmasked bytes {pc:#x}')
    entry['bindings'] = []
    mask = set()
    for rel, dest in zip(fn[0].rela(fn[2]), EDGES[pc], strict=True):
        entry['bindings'].append(bind(im, group, pc, body, rel, dest))
        off = rel[0]
        mask.update(range(off, off+4))
        bad = bytearray(body)
        bad[off] ^= 1
        require(compare(fn[3], bad, entry['relocations'])['relocation_qualified'], 'mask')
        try:
            bind(im, group, pc, bad, rel, dest)
        except ValueError:
            continue
        raise ValueError('masked redirect accepted')
    for i in set(range(len(body))) - mask:
        bad = bytearray(body)
        bad[i] ^= 1
        require(not compare(fn[3], bad, entry['relocations'])['relocation_qualified'], 'mutation')
    return len(body)-len(mask), len(entry['bindings'])


def run(directory):
    im = image()
    info = dict(target_sha256=SHA256, native=native(im), records=[], supporting=[])
    group = paths(Units(directory, 'listen-bind'), Units(directory, 'timer'))
    pos, unmasked, redirects, raw = 0, 0, 0, []
    for pc, (u, fn) in group.items():
        entry = row(im, u, pc, fn, pos)
        if pc in EDGES:
            n, m = check(im, group, pc, entry)
            unmasked += n
            redirects += m
        else:
            require(entry['comparison'] is None, 'recheck extent')
        key = 'records' if pc in EDGES and pc != SLEEP[2] else 'supporting'
        info[key].append(entry)
        raw.append(fn[3].hex()+'\n')
        pos += len(fn[3])
    info['controls'] = dict(unmasked=unmasked, redirects=redirects)
    return info, ''.join(raw)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    report, raw = run(args.directory)
    for name, data in [('records.json', json.dumps(report, indent=2)+'\n'), ('rebuilt.hex', raw)]:
        if args.write:
            (HERE / name).write_text(data)
        else:
            require((HERE / name).read_text() == data, name+' changed')
    print(SHA256, report['controls'], len(report['native']['calls']), 'calls')
    for key in ('records', 'supporting'):
        for r in report[key]:
            c = r['comparison']
            print(key, hex(r['start']), r['end']-r['start'], r['source_size'],
                  (c['raw_equal_bytes'], c['non_relocation_bytes'],
                   c['non_relocation_difference_offsets']) if c else 'extent mismatch')

