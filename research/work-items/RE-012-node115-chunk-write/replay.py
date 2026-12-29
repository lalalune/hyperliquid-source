"""RE-012. #115 write policy, framed data ownership and chunk deadlines."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-012-node115-registry-keys'))
from replay import SHA256, Units, compare, displacement, image, require, row, sha, stable, summarize
from verify import bind, check_switch

OUTER = 0x5a5c270
WRITE, AUTO, BODY = 0x5ab2e60, 0x5ab6ce0, 0x5ab5be0
INNER, OP, TRANSFER, MEASURE, TIMEOUT = 0x5a3bb10, 0x5a419b0, 0x5a47f20, 0x5a483f0, 0x5a44d30
BUFFER, CHUNK, ELAPSED = 0x5a59590, 0x5a47700, 0x5a47a00
FREE, UNWIND, ABORT = 0x64df4a0, 0x63f0a50, 0x64df4c0
TIMER, SLEEP = 0x5a52490, 0x5a423a0
A, B = 0x64dfdc8, 0x64dfdb8
LOCATION, SWITCH = 0x64bb1b8, 0x93a0f8
BINDINGS = {
    AUTO: [SWITCH, BODY, BUFFER, LOCATION, 0x64e1360, LOCATION, 0x64e1368, UNWIND,
           BUFFER, UNWIND, ABORT],
    OUTER: [TRANSFER, FREE, FREE, UNWIND],
    INNER: [TRANSFER, FREE, FREE, UNWIND], OP: [BUFFER],
    TRANSFER: [TIMEOUT, BUFFER, BUFFER, UNWIND], MEASURE: [TIMEOUT, BUFFER, UNWIND],
    TIMEOUT: [BUFFER, A, B, TIMER, SLEEP, ABORT, TIMER, UNWIND, ABORT],
    BUFFER: [CHUNK, FREE, FREE, UNWIND, FREE, FREE, UNWIND],
    CHUNK: [A, B, TIMER, TIMER, ABORT, UNWIND],
    ELAPSED: [A, B, TIMER, TIMER, ABORT, UNWIND],
}
INDIRECT = {
    A: ('9drop_slow', 0x5ce8da0), B: ('9drop_slow', 0x5ce86d0), FREE: ('_rjem_sdallocx', 0x635de30),
    ABORT: ('panic_in_cleanup', 0x1680cab), 0x64e1360: ('async_fn_resumed_panic', 0x1681e80),
    0x64e1368: ('async_fn_resumed', 0x1681e60),
}
SITES = {
    AUTO: [0x5ab358f, 0x5a646f9], BODY: [0x5ab34a9, 0x5ab6d5e],
    OUTER: [0x5a801e0], INNER: [0x5ab3a15], OP: [0x5ab3935, 0x5ab39ae, 0x5ab39c4],
    TRANSFER: [0x5ab3620, 0x5ab39ee, 0x5a7fe43], MEASURE: [0x5ab39dc], TIMEOUT: [0x5ab3670, 0x5ab398d],
    0x5b26b00: [0x5ab3653], BUFFER: [0x5ab34db, 0x5ab35c5, 0x5ab390e, 0x5ab6d81, 0x5ab6dd1],
    CHUNK: [0x5ab69e0, 0x5ab6c74], ELAPSED: [0x5ab6c62],
    0x6355900: [0x5ab5c8d, 0x5ab5ce8, 0x5ab5e01], 0x635a7a0: [0x5ab5e92],
    0x477e950: [0x5ab5d26], 0x477f040: [0x5ab5e3f],
    0x47855c0: [0x5ab5f70], 0x4ece720: [0x5ab5f96],
    0x5c842e0: [0x5ab5c4a, 0x5ab5ebe, 0x5ab6481, 0x5ab64b8, 0x5ab6984],
    0x5c84210: [0x5ab5f02, 0x5ab69b7], 0x15ed960: [0x5ab64a0],
    0x5cdfc90: [0x5ab67ec], 0x4ece740: [0x5ab6854], 0x5ce94c0: [0x5ab689a],
    TIMER: [0x5ab690d], 0x5aa9050: [0x5ab6961],
}
FIELDS = {
    0x5ab2edc: '66c783f90a0000000031f64088b3f80a0000', 0x5ab3406: '803e000f843c010000',
    0x5ab3471: '48c783c007000000000000', 0x5ab3491: '66c783a00a00000000',
    0x5ab354b: '48c783a80700000000000048be0000000000004e40', 0x5ab3658: '49c70702000000',
    0x5ab5c38: '80bbe0020000010f853f010000',
    0x5ab5c58: 'b96e0000004c89e048f7e10f80f904000048c1e80248b9c3f5285c8fc2f52848f7e14989d749c1ef024d8d7718',
    0x5ab5c9c: '448920', 0x5ab5d84: '49be00000000000000804531ff',
    0x5ab5e77: '4983c7044d39ef76054d89efeb26', 0x5ab5f8d: '4c89e048c1e820741a',
    0x5ab5ff8: '44887804', 0x5ab6052: '48c7838000000000093d00',
    0x5ab63c1: '66c783d20200000001', 0x5ab6792: '488b5278f048014a10',
    0x5ab6a6c: '807b30007508f20f1005f6309afa', 0x5ab6a81: '4c8d3d645be8fa4c89bbb800000048c783c000000009000000',
    0x5ab6aaf: '488993e00000004889b3e8000000', 0x5ab6952: '488d3d77bd97fa',
}


def observe(im):
    rel = im.relative()
    out = dict(calls=[], fields=[], locations=[])
    for dest, pcs in SITES.items():
        for pc in pcs:
            code = im.read(pc, 6)
            if code[0] == 0xe8:
                code = code[:5]
                operand = target = displacement(pc, code, 1)
            else:
                require(code[:2] == b'\xff\x15', f'call at {pc:#x}')
                operand = displacement(pc, code, 2)
                target = rel[operand]
            require(target == dest, f'call target at {pc:#x}')
            out['calls'].append(dict(site=pc, caller=im.fde(pc), instruction=code.hex(),
                                     operand=operand, destination=im.exact_fde(dest)))
    for pc, data in FIELDS.items():
        require(im.read(pc, len(data)//2) == bytes.fromhex(data), f'field at {pc:#x}')
        out['fields'].append(dict(site=pc, instruction=data))
    for slot, suffix, line, col in [
            (LOCATION, 'tcp/write.rs', 15, 120), (0x64bb170, 'tcp/write.rs', 34, 17),
            (0x64bb188, 'tcp/write.rs', 54, 13), (0x64bb098, 'tcp/tcp_stream.rs', 60, 82),
            (0x64b81f0, 'base/src/lu.rs', 16, 16), (0x64b8160, 'base/src/lu.rs', 33, 16)]:
        path, l, c = im.location(slot, rel)
        require(path.endswith(suffix) and (l, c) == (line, col), 'source coordinate')
        out['locations'].append(dict(slot=slot, path=path, line=l, column=c))
    require(im.read(0x459b70, 8) == struct.pack('<d', 20.0), 'chunk fallback')
    require(im.read(0x93c5ec, 9) == b'tcp_chunk', 'label')
    template = b'\x0clu::timeout \xc0\x02: \xc0\0'
    require(im.read(0x4326d0, len(template)) == template and
            displacement(0x5ab6943, im.read(0x5ab6943, 7), 3) == 0x64e0178 and
            rel[0x64e0178] == 0x5ce9840, 'timeout format and elapsed Display')
    out.update(template=template.hex(), label=im.read(0x93c5ec, 9).decode())
    return out


def root(u, fragment):
    n, = (n for n in u.all if n.startswith('_ZN') and fragment in n)
    return u.func(None, (n, '', 0, 0, 0))


def copy_identity(fn):
    # The driver can contain a local copy in each codegen unit.
    obj, name, sec, code = fn
    return name, code, [(i, k, a, stable(sym[0])) for i, k, a, sym in obj.rela(sec)]


def resolve(im, u, pc, fn, code, relocation, expected, group):
    off, kind, add, sym = relocation
    require(add == -4 and displacement(pc, code, off) == expected, f'operand at {pc+off:#x}')
    obj, _, sec, _ = fn
    if expected == LOCATION:
        require(kind == 2, 'source location')
        owner, section, index = u.data(obj, sym)
        size, line, col = struct.unpack_from('<QII', owner.data[section], index+8)
        (_, k, a, path), = (r for r in owner.rela(section) if r[0] == index)
        owner, section, pos = u.data(owner, path)
        file = owner.data[section][pos+a:pos+a+size].decode()
        require(k == 1 and file.endswith('tcp/asynchronous.rs'), 'writer coordinate')
        return dict(offset=off, operand=expected, source_location=['tcp/asynchronous.rs', line, col],
                    target_location=im.location(expected, im.relative()))
    record = bind(im, pc, code, obj, sec, relocation, [])
    if expected == SWITCH:
        require(kind == 2 and record['offsets'] == [34, 204, 191, 119], 'writer dispatch')
    elif expected in INDIRECT:
        fragment, callee = INDIRECT[expected]
        require(kind == 9 and fragment in sym[0] and record['target'] == callee, 'relative slot')
    elif expected == UNWIND:
        stub = im.read(UNWIND, 6)
        slot = displacement(UNWIND, stub, 2)
        require(kind == 4 and stub[:2] == b'\xff\x25' and im.imports[slot] == sym[0]
                == '_Unwind_Resume', 'unwind import')
        record['import_slot'] = slot
    else:
        require(kind == 4, 'direct cleanup')
        callee = u.func(obj, sym)
        if expected in group:
            require(copy_identity(callee) == copy_identity(group[expected]), 'cleanup edge')
        elif expected == TIMER:
            require('Option$LT$tokio..runtime..Timer' in callee[1], 'optional timer')
        elif expected == SLEEP:
            # With no separate drop for the operation this Timeout collapses
            # to the same 96-byte cleanup as Sleep.
            require('timeout..Timeout' in callee[1] and len(callee[3]) == 96, 'timer-only cleanup')
        else:
            raise ValueError(f'unknown callee {expected:#x}')
        record['child_sha256'] = sha(callee[3])
    return record


def check_diagnostic(u, write, offsets):
    obj, _, sec, data = write
    previous = json.loads((HERE.parent / 'RE-012-node115-client-diagnostics' / 'records.json').read_text(encoding="utf-8"))
    old = previous['records'][0]['bindings']
    fields = {o: (k, a, sym) for o, k, a, sym in obj.rela(sec)}
    for off, record in zip(offsets, old, strict=True):
        k, add, sym = fields[off]
        require(k in (2, 4, 9) and add == -4 and stable(sym[0]) == record['symbol'], 'diagnostic field')
        if 'literal' in record:
            literal = bytes.fromhex(record['literal'])
            o, s, p = u.data(obj, sym)
            require(o.data[s][p:p+len(literal)] == literal, 'diagnostic literal')
        if record['destination'] in (0x5829ea0, 0x582a220):
            item, = (r for r in previous['records'] if r['start'] == record['destination'])
            require(sha(u.func(obj, sym)[3]) == item['source_body_sha256'], 'limited display')
    return dict(source_sha256=sha(data), offsets=offsets)


def run(multi, single):
    im = image()
    many, one = Units(multi, 'chunks'), Units(single, 'chunks')
    write, timed, body = (root(many, key) for key in ('Client5write28', '11write_timed28', '10write_body28'))
    caller = root(one, 'Client5write28')
    policy = one.child(caller, 1826, '11write_timed')
    send = one.child(policy, 127, '10write_body')
    require(one.child(caller, 1608, '10write_body') == send, 'shared body')
    drop = one.child(policy, 162, 'write_body')
    single_group = {AUTO: policy, BODY: send, BUFFER: drop}
    buffer = many.child(timed, 2636, 'write_body')
    multi_group = {
        OUTER: root(many, 'drop_in_place$LT$net_utils..tcp..client..Client..write..'),
        INNER: many.child(write, 1856, 'write_inner'), OP: many.child(write, 1704, 'write_inner'),
        TRANSFER: many.child(write, 1249, 'transfer'), TIMEOUT: many.child(write, 1062, 'Timeout'),
        MEASURE: many.child(write, 1767, 'measure'), BUFFER: buffer,
        CHUNK: many.child(buffer, 24, 'transfer'), ELAPSED: many.child(timed, 2906, 'measure'),
    }
    require(copy_identity(many.child(body, 2918, 'measure')) == copy_identity(multi_group[ELAPSED]),
            'common chunk measurement')
    for fn, u, offset in [(send, one, 3037), (body, many, 2253)]:
        (sym,) = (s for i, k, a, s in fn[0].rela(fn[2]) if (i, k, a) == (offset, 2, -4))
        owner, sec, pos = u.data(fn[0], sym)
        require(owner.data[sec][pos:pos+9] == b'tcp_chunk', 'rebuilt chunk label')
    report = dict(target_sha256=SHA256, native=observe(im), records=[], unmatched=[],
                  diagnostic=[
                      check_diagnostic(one, caller, [154, 211, 242, 257, 279, 292]),
                      check_diagnostic(many, write, [139, 193, 218, 230, 249, 262])])
    raw, pos, tested, redirected = [], 0, 0, 0
    for pc, edges in BINDINGS.items():
        u, group = (one, single_group) if pc == AUTO else (many, multi_group)
        fn = group[pc]
        item = row(im, u, pc, fn, pos)
        require(item['comparison']['relocation_qualified'], f'qualification at {pc:#x}')
        item.update(profile='single' if u == one else 'multi', bindings=[])
        src = fn[3]
        code = bytes.fromhex(item['target'])
        masked = set()
        for r, dest in zip(fn[0].rela(fn[2]), edges, strict=True):
            masked.update(range(r[0], r[0]+4))
            result = resolve(im, u, pc, fn, code, r, dest, group)
            item['bindings'].append(result)
            bad = bytearray(code)
            bad[r[0]] ^= 1
            require(compare(src, bad, item['relocations'])['relocation_qualified'], 'field mask')
            try:
                resolve(im, u, pc, fn, bad, r, dest, group)
            except ValueError:
                redirected += 1
            else:
                raise ValueError('redirected operand accepted')
        for off in set(range(len(src))) - masked:
            bad = bytearray(code)
            bad[off] ^= 1
            require(not compare(src, bad, item['relocations'])['relocation_qualified'], 'opcode mutation')
            tested += 1
        report['records'].append(item)
        raw.append(src.hex()+'\n')
        pos += len(src)
    switch = report['records'][0]['bindings'][0]
    for index in range(4):
        bad = bytearray.fromhex(switch['switch_bytes'])
        bad[index*4] ^= 1
        try:
            check_switch(bad, SWITCH, AUTO, switch['offsets'])
        except ValueError:
            continue
        raise ValueError('redirected switch')
    report['controls'] = dict(unmasked=tested, redirected=redirected, switch=4)
    report['summary'] = summarize([r['comparison'] for r in report['records']])
    for pc, fn, u in [(WRITE, caller, one), (BODY, send, one), (BUFFER, drop, one),
                      (WRITE, write, many), (AUTO, timed, many), (BODY, body, many)]:
        info = row(im, u, pc, fn, pos)
        require(info['comparison'] is None, f'recheck negative {pc:#x}')
        info['profile'] = 'single' if u == one else 'multi'
        report['unmatched'].append(info)
        raw.append(fn[3].hex()+'\n')
        pos += len(fn[3])
    return report, ''.join(raw)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('multi', type=Path)
    parser.add_argument('single', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    report, raw = run(args.multi, args.single)
    for file, data in [('records.json', json.dumps(report, indent=2)+'\n'), ('rebuilt.hex', raw)]:
        if args.write:
            (HERE / file).write_text(data, encoding="utf-8")
        else:
            require((HERE / file).read_text(encoding="utf-8") == data, file+' differs')
    print(SHA256, report['summary'], report['controls'])
    print(len(report['native']['calls']), 'calls')
    for r in report['records'] + report['unmatched']:
        print(r['profile'], hex(r['start']), r['end']-r['start'], r['source_size'],
              r['comparison']['raw_equal_bytes'] if r['comparison'] else 'extent mismatch')
