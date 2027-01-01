"""RE-012 #3911. Static comparison of 13 maybe_block_in_place unwind records."""
import bisect
import hashlib
import json
from pathlib import Path
import struct
import sys

import capstone

sys.path.insert(0, 'tools')
from unwind_compare_115 import Object, SHA256, TARGET, parse_lsda, require, sections

WORK = Path('work/i3911-pair-b')
LEDGER = Path('research/work-items/RE-002-node115-unwind-comparison')
# Linked starts -> (incoming E8, expected exception table). Keep identical tables distinct.
SITES = {
    0x4e44fd0: (0x56490a7, 0x37d538), 0x4e462b0: (0x5649e37, 0x37d778),
    0x4e46b50: (0x5647767, 0x37d82c), 0x4e47060: (0x5648447, 0x37d904),
    0x4e47ca0: (0x5648a77, 0x37da38), 0x4e45700: (0x5647df1, 0x37d610),
    0x4e47570: (0x5860adc, 0x37d994), 0x4e483d0: (0x5860d25, 0x37db58),
    0x4e49110: (0x5860882, 0x37dca0), 0x4e465a0: (0x5860742, 0x37d7c0),
    0x4e48760: (0x5860e5c, 0x37dba4), 0x4e49490: (0x5860bfc, 0x37dce8),
    0x4e4a1e0: (0x58609bc, 0x37de74),
}
CIE, SLOT = 0x103d604, 0x64efa28
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def i32(data, offset):
    return struct.unpack_from('<i', data, offset)[0]


def read(name, va, size):
    s = sec[name]
    offset = va - s['address']
    require(0 <= offset <= s['size'] - size, f'{va:#x} outside {name}')
    pos = s['offset'] + offset
    return node[pos:pos+size]


def frame(va):
    """Find the covering header entry by binary search and follow the actual FDE."""
    h = sec['.eh_frame_hdr']['address']
    head = read('.eh_frame_hdr', h, 12)
    require(head[:4] == bytes.fromhex('011b033b') and h+4+i32(head, 4) == sec['.eh_frame']['address'], 'hdr')
    def row(j):
        return read('.eh_frame_hdr', h + 12 + 8*j, 8)
    j = bisect.bisect_right(range(i32(head, 8)), va, key=lambda k: h+i32(row(k), 0)) - 1
    entry = row(j)
    start, f = h+i32(entry, 0), h+i32(entry, 4)
    raw = read('.eh_frame', f, 4+i32(read('.eh_frame', f, 4), 0))
    require(start == f+8+i32(raw, 8) <= va < start+i32(raw, 12), 'FDE interval')
    return start, i32(raw, 12), j, entry, f, raw


def linked_slots():
    rows = {}
    for name in ('.rela.dyn', '.rela.plt'):
        s = sec[name]
        for pos in range(s['offset'], s['offset']+s['size'], 24):
            slot, info, add = struct.unpack_from('<QQq', node, pos)
            if slot in (0x64b0f20, SLOT, 0x64df848, 0x64df4c0, 0x64e61d8, 0x64e61e0, 0x64ee178):
                require(slot not in rows, 'duplicate slot')
                rows[slot] = (info, add, node[pos:pos+24].hex())
    for slot, target in [(SLOT, 0x5cad7b0), (0x64df848, 0x1681e40), (0x64df4c0, 0x1680cab),
                         (0x64e61d8, 0x5cfeb40), (0x64e61e0, 0x5ce9880)]:
        require(rows[slot][:2] == (8, target) and frame(target)[0] == target, 'RELATIVE')
    require(rows[0x64b0f20][:2] == (8, 0x444056)
            and read('.rodata', 0x444056, 31) == b'z_forks/bincode-fork/src/lib.rs'
            and read('.data.rel.ro', 0x64b0f20, 24) == struct.pack('<QQII', 0, 31, 171, 22), 'node Location')
    entry = next(w for w in json.loads(Path('research/byte-windows/dep-rust-std.json').read_text())['windows']
                 if w['id'] == 'node115-std-5cad7b0')
    require(entry['start'] == 0x5cad7b0 and frame(entry['start'])[1] == 1439 and
            sha(read('.text', entry['start'], 1439)) == entry['target_body_sha256'], 'personality')
    plt = read('.plt', 0x63f0a50, 6)
    info, add, _ = rows[0x64ee178]
    sym = read('.dynsym', sec['.dynsym']['address'] + 24*(info >> 32), 24)
    require(plt[:2] == b'\xff\x25' and 0x63f0a56+i32(plt, 2) == 0x64ee178 and
            (info & 0xffffffff, add) == (7, 0) and
            read('.dynstr', sec['.dynstr']['address']+i32(sym, 0), 15) == b'_Unwind_Resume\0', 'PLT')
    return {hex(k): v[2] for k, v in rows.items()}


def objects(run, lengths):
    found = {}
    for p in sorted((WORK/run).glob('*/driver.blocking.*.o')):
        obj = Object(p.read_bytes())
        for names, idx, off, size in obj.functions():
            if size in lengths and any(n.startswith('_ZN8blocking20maybe_block_in_place') for n in names):
                require(size not in found and off == 0 and size == len(obj.section(idx)), 'unique STT_FUNC')
                found[size] = obj, idx, names[0]
    return found


def compare(obj, idx, start, f, target, table):
    result = obj.frame(idx, 0)
    require(result is not None, 'missing FDE for function')
    eh, pos, end, (cie, meta), at = obj._sites[idx, 0]
    raw = obj.section(eh)[pos:end]
    rels = obj.relocations(eh)
    offsets = (at+19, pos+8, pos+17)
    require({x for x in rels if at <= x < at+len(cie) or pos <= x < end} == set(offsets), 'PC32 set')
    for x in offsets:
        kind, sym, add = rels[x]
        require((kind, add, i32(obj.section(eh), x)) == (2, 0, 0), 'PC32 inputs')
    ref, zero = obj.place(rels[at+19])
    require(meta['augmentation'] == 'zPLR' and zero == 0 and obj.section(ref) == bytes(8)
            and obj.symbol(rels[at+19][1]) == 'DW.ref.rust_eh_personality', 'DW.ref')
    kind, sym, add = obj.relocations(ref)[0]
    require((kind, obj.symbol(sym), add) == (1, 'rust_eh_personality', 0), 'R_X86_64_64')
    ls, off = obj.place(rels[pos+17])
    require(obj.place(rels[pos+8]) == (idx, 0) and off == 0 and not obj.relocations(ls)
            and obj.section_name(ls).startswith('.gcc_except_table.'), 'section links')
    common = cie[:19]+struct.pack('<i', SLOT-CIE-19)+cie[23:]
    require(common == read('.eh_frame', CIE, 32), 'placed CIE')
    placed = bytearray(raw)
    struct.pack_into('<Ii', placed, 4, f+4-CIE, start-f-8)
    struct.pack_into('<i', placed, 17, table-f-17)
    require(placed == target, 'placed FDE')
    blob = obj.section(ls)
    actual = read('.gcc_except_table', table, len(blob))
    require(blob == actual and len(blob) % 4 == 0, 'raw exception section')
    decoded = parse_lsda(actual, 0, len(actual), None)
    payload = len(decoded['raw'])
    require(result['lsda'] == decoded['raw'] and result['sites'] == decoded['sites'] and
            decoded['filters'] == {1: (-1,)} and decoded['types'] == () and
            blob[payload:] == bytes(-payload % 4), 'LSDA structure')
    data = dict(object_fde=raw.hex(), node_fde=target.hex(), eh_offsets=[at, pos], lsda_section=ls,
                pc32_symbols=[obj.symbol(rels[x][1]) for x in offsets], exception_hex=blob.hex(),
                payload=payload, sites=decoded['sites'])
    return data, (cie.hex(), common.hex()), (eh, pos, at, ls)


def xrefs(va, body, obj, idx, sites):
    """Index calls by the last byte before the return PC. Keep gaps distinct from pad zero."""
    caller = SITES[va][0]
    base, length = frame(caller)[:2]
    incoming = read('.text', caller, 5)
    require(incoming[:1] == b'\xe8' and caller+5+i32(incoming, 1) == va and any(
        a == caller and mn == 'call' for a, _, mn, _ in MD.disasm_lite(read('.text', base, length), base)),
        'incoming call')
    ins = {a: (n, mn) for a, n, mn, _ in MD.disasm_lite(body, va)}
    require(sum(n for n, _ in ins.values()) == len(body), 'decode extent')
    edges, overflow, actions = {}, [], set()
    for j, (off, size, pad, action) in enumerate(sites):
        require(va+off in ins and (off+size == len(body) or va+off+size in ins)
                and va+pad in ins and action in (0, 1), 'site boundaries')
        if action:
            actions.add(j)
    for a, (n, mn) in ins.items():
        if mn != 'call':
            continue
        k = a+n-4-va
        kind, symbol, add = obj.relocations(idx)[k]
        require((body[a-va:k], kind, add) in ((b'\xe8', 4, -4), (b'\xff\x15', 9, -4)), 'call field')
        dst = a+n+i32(body, k)
        rows = [j for j, (off, size, _, _) in enumerate(sites) if off <= k+3 < off+size]
        require(len(rows) <= 1 and (bool(rows) or dst == 0x64df4c0), 'site membership')
        row = rows[0] if rows else None
        name = obj.symbol(symbol)
        if row in actions:
            pad = va+sites[row][2]
            require(ins[pad][1] == 'call' and pad+6+i32(body, pad+2-va) == 0x64df4c0, 'cleanup failure')
            actions.remove(row)
        if dst == 0x64df848:
            require('panic_const_sub_overflow' in name and body[k-9:k-6] == b'\x48\x8d\x3d'
                    and a+i32(body, k-6) == 0x64b0f20, 'overflow Location')
            kind, sym, add = obj.relocations(idx)[k-6]
            loc = obj.syms[sym][2]
            require((kind, add, obj.syms[sym][3]) == (2, -4, 0), 'Location PC32')
            zero, length, line, col = struct.unpack('<QQII', obj.section(loc))
            kind, sym, add = obj.relocations(loc)[0]
            _, _, pool, value, _ = obj.syms[sym]
            path = obj.section(pool)[value+add:value+add+length]
            require((kind, zero, line, col) == (1, 0, 118, 22) and
                    path.endswith(b'net-utils-maybe-block-in-place-wave3/lib.rs'), 'probe Location')
            overflow.append((a, va+sites[row][2] if sites[row][2] else None))
        if dst in (0x64df4c0, 0x64e61d8, 0x64e61e0, 0x63f0a50):
            role = {0x64df4c0: 'panic_in_cleanup', 0x64e61d8: 'exit_runtime..Reset',
                    0x64e61e0: 'block_in_place..Reset', 0x63f0a50: '_Unwind_Resume'}[dst]
            require(role in name, 'cleanup role')
        edges[a] = [body[a-va:a-va+n].hex(), hex(dst), row]
    require(not actions and sum(e[1] == '0x63f0a50' for e in edges.values()) == 1, 'cleanup calls')
    routes = []
    for a, pad in overflow:
        if pad is None:
            routes.append([hex(a), None])
            continue
        first = next(x for x in edges if x >= pad)
        require(all(ins[x][1] in ('mov', 'lea') for x in ins if pad <= x < first), 'landing prefix')
        sym = obj.relocations(idx)[first+ins[first][0]-4-va][1]
        name = obj.symbol(sym)
        require('drop' in name and sites[edges[first][2]][3] == 1, 'protected destructor')
        routes.append([hex(a), hex(pad), hex(first), edges[first][1], name.split('17h')[0]])
    return dict(caller=[hex(base), hex(caller), incoming.hex()], calls={hex(a): e for a, e in edges.items()},
                overflow=routes)


def controls(obj, idx, args, where):
    eh, pos, at, ls = where
    base = obj.sh[eh][4]
    t = obj.sh[ls][4]
    places = {'cie_cfa': base+at+26, 'range': base+pos+12, 'cfa': base+pos+23,
              'pc': base+pos+8, 'personality': base+at+19, 'lsda_pointer': base+pos+17,
              'site_length': t+6, 'landing': t+13, 'action': t+5+obj.section(ls)[4],
              'alignment': t+len(obj.section(ls))-1}
    s = obj.rela[eh]
    for p in range(s[4], s[4]+s[5], 24):
        label = {at+19:'personality', pos+8:'pc', pos+17:'lsda'}.get(i32(obj.data, p))
        if label:
            places[label+'_addend'] = p+16
    require(len(places) == 13, 'mutation count')
    for label, p in places.items():
        data = bytearray(obj.data)
        data[p] ^= 1
        try:
            compare(Object(bytes(data)), idx, *args)
        except ValueError:
            continue
        raise ValueError(f'accepted changed {label}')
    return list(places)


def run(build):
    registry = json.loads(Path('research/byte-windows/fp-transport.json').read_text())['windows']
    windows = {w['start']: w for w in registry if w['start'] in SITES and w['component'] == 'transport'
               and w['target'] == 'node115' and not w.get('dependency') and not w.get('unwind')}
    require(windows.keys() == SITES.keys(), 'registry selection')
    opened = {int(s, 16): line.split()[1] for line in (LEDGER/'open.tsv').read_text().splitlines()[1:]
              for s in line.split()[5:]}
    with (LEDGER/'results.tsv').open() as ledger:
        next(ledger)
        require(all(int(line.split('\t', 1)[0], 16) not in windows for line in ledger), 'already compared')
    lengths = {w['end']-w['start'] for w in windows.values()}
    compiled = objects(build, lengths)
    require(compiled.keys() == lengths, 'incomplete build')
    records = {}
    for va, (_, table) in SITES.items():
        w = windows[va]
        start, length, j, entry, f, target = frame(va)
        require(start == va and va+length == w['end'], 'complete range')
        obj, idx, symbol = compiled[length]
        src = w['source']
        prev = Path(src['path']).parent
        old = next(r for r in json.loads((prev/'comparison.json').read_text())['records'] if r['start'] == va)
        code = obj.section(idx)
        linked = read('.text', va, length)
        off = old.get('unlinked_offset', src['offset'])
        require(sha(linked) == w['target_body_sha256'] and sha(code) == old['unlinked_body_sha256'] and
                code == (prev/'unlinked.bin').read_bytes()[off:off+length], 'body binding')
        rels = obj.relocations(idx)
        _, fields = obj.body(idx, 0, length)
        skip = {i for p, n in fields for i in range(p, p+n)}
        require(all(kind in (2, 4, 9, 22) and add == -4 for kind, _, add in rels.values())
                and obj.relaxed(idx, 0, code, linked)
                and all(x == y or i in skip for i, (x, y) in enumerate(zip(code, linked))), 'code fields')
        args = va, f, target, table
        data, common, where = compare(obj, idx, *args)
        tested = controls(obj, idx, args, where)
        if va == 0x4e44fd0:
            twin = SITES[0x4e46b50][1]
            require(read('.gcc_except_table', twin, 72) == obj.section(where[3]), 'same table bytes')
            try:
                compare(obj, idx, va, f, target, twin)
            except ValueError as exc:
                require(str(exc) == 'placed FDE', 'unexpected twin failure')
            else:
                raise ValueError('accepted redirected twin')
        data.update(xrefs(va, linked, obj, idx, data['sites']))
        require(len(data['exception_hex'])//2 == data['payload']+3, 'alignment length')
        data.update(window=w['id'], previous=opened[va], size=length, symbol=symbol, section=idx,
                    object_body_sha256=sha(code), target_body_sha256=sha(linked), header=[j, entry.hex()],
                    code_raw_equal=sum(x == y for x, y in zip(code, linked)), fde=hex(f), lsda=hex(table),
                    fields=[[k, v[0]] for k, v in rels.items()])
        records[hex(va)] = data
        print(f'{va:#x} {f:#x} {table:#x}  {length} B  LSDA {data["payload"]}+3  {len(data["sites"])} rows')
    totals = dict(windows=len(records), compiled_shapes=len(compiled), controls=len(tested)*len(records)+1)
    for key, count in [('size', lambda r:r['size']), ('raw_code', lambda r:r['code_raw_equal']),
                       ('fields', lambda r:len(r['fields'])), ('rows', lambda r:len(r['sites'])),
                       ('actions', lambda r:sum(s[3] for s in r['sites'])), ('calls', lambda r:len(r['calls'])),
                       ('lsda', lambda r:r['payload']), ('lsda_aligned', lambda r:len(r['exception_hex'])//2),
                       ('placed_fde', lambda r:len(r['node_fde'])//2),
                       ('raw_equal_fdes', lambda r:r['node_fde'] == r['object_fde'])]:
        totals[key] = sum(count(r) for r in records.values())
    print(totals)
    return dict(node115=SHA256, totals=totals,
                overflow_location=dict(node_hex=read('.data.rel.ro', 0x64b0f20, 24).hex(),
                                       node_path=read('.rodata', 0x444056, 31).decode(),
                                       probe=['wave3/lib.rs', 118, 22]), controls=tested+['redirect identical LSDA once'],
                cie=dict(address=hex(CIE), object=common[0], placed=common[1]),
                dynamic=linked_slots(), records=records)


if __name__ == '__main__':
    node = Path(TARGET).read_bytes()
    require(sha(node) == SHA256, 'wrong target')
    sec = {s['name']:s for s in sections(node)}
    result = run('a')
    require(result == run('b'), 'builds disagree')
    with (WORK/'records.json').open('w') as out:
        items = result.pop('records')
        out.write(json.dumps(result, sort_keys=True)[:-1] + ',\n"records": {\n')
        out.write(',\n'.join(json.dumps(key, sort_keys=True)+': '+json.dumps(row, separators=(',', ':'), sort_keys=True)
                              for key, row in items.items()))
        out.write('\n}}\n')
