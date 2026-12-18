"""RE-005 #3912. Follow buffered readers' in-lane GOTPCREL references into core and alloc."""
import argparse
from collections import Counter, defaultdict
from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import struct

from buffered import frame, compare, digest, extract, require, rust, uw, unwind
from errors import EXTRA, HERE, SELECT, baseline


def local(h):
    return 0x1400000 <= h < 0x2624460


def definition(ob, s, globals_):
    _, _, i, v, n = ob.syms[s]
    if i:
        if ob.syms[s][1] == 3:
            n, = [z for _, j, w, z in ob.functions() if (j, w) == (i, v)]
        return ob, i, v, n
    require(s >= next(t[7] for t in ob.sh if t[1] == 2), 'local import')
    result, = globals_[ob.symbol(s)]
    return result


def exports(objects):
    index = defaultdict(list)
    for ob in objects:
        first = next(t[7] for t in ob.sh if t[1] == 2)
        for s, (_, _, i, v, n) in enumerate(ob.syms):
            if s >= first and i and n:
                index[ob.symbol(s)].append((ob, i, v, n))
    return index


def arguments(rows, im):
    # Only the literal and sequential-argument opcodes observed in these constructors.
    write = 0x1680500
    checks = [(write, 17, '4889cb4989d5'), (write, 60, '48c745d000000000'),
              (write, 148, '4181ffc0000000753f4c8b7dd04c89f848c1e004'),
              (write, 350, '488b3c03488d75b8ff54030884c0754149ffc74c897dd0'),
              (0x141e3a0, 15, '4989d64989f7'), (0x18be120, 17, '41f6c601750e4889e74c89f2ff15'),
              (0x18be120, 125, 'c60306'), (0x17fbb40, 74, '488d542420e8'),
              (0x17fbab0, 110, '488d5424104889dfe8')]
    for h, t, expected in checks:
        require(im.at(h+t, len(expected)//2).hex() == expected, 'argument transfer')
        print('argument transfer', hex(h), t, expected)
    require(im.pointers[im.operand(0x18be120, 31)] == 0x141e3a0, 'custom formatter')
    for h, fmt, offsets, methods in [
            (0x17fbb40, 70, [36, 58], [0x1689420, 0x2d49fb0]),
            (0x17fbab0, 45, [33], [0x24a7c50]),
            (0x17fbab0, 106, [72, 94], [0x24a7c50, 0x5c4f1a0])]:
        r = rows[h]
        require(im.operand(h, 80 if h == 0x17fbb40 else 119) == 0x18be120, 'custom call')
        raw = bytes.fromhex(r['formats'][fmt])
        require(im.at(im.operand(h, fmt), len(raw)) == raw, 'format descriptor')
        fields = {f['offset']:f['kind'] for f in r['fields']}
        start = 32 if h == 0x17fbb40 else 16
        next_arg = pos = 0
        trace = []
        while pos < len(raw) and raw[pos]:
            op = raw[pos]
            pos += 1
            if op == 0xc0:
                t = offsets[next_arg]
                addr = im.operand(h, t)
                fn = im.pointers[addr] if fields[t] == 9 else addr
                slot = start+16*next_arg+8
                require(fn == methods[next_arg] and im.at(h+t+4, 5) == bytes.fromhex('48894424')+bytes([slot]),
                        'argument method')
                trace.append((slot, hex(fn)))
                next_arg += 1
            else:
                require(op < 128 and pos+op < len(raw), 'literal length')
                trace.append(raw[pos:pos+op].decode())
                pos += op
        require(pos == len(raw)-1 and raw[pos] == 0 and next_arg == len(methods), 'descriptor extent')
        print('format', hex(h), fmt, trace)


def seeds(root, mode, im, node, deps):
    units = 16 if mode == 'rmp' else 24
    with redirect_stdout(io.StringIO()):
        rows = extract(root, mode, im, selection=SELECT | EXTRA, trace=True, units=units)
    saved = json.loads((HERE/'errors.json').read_bytes())['data'][mode]
    objects = [uw.Object(p.read_bytes()) for p in sorted(deps.glob('family_b_bin-*.family_b-*.rcgu.o.rcgu.o'))]
    index = exports(objects)
    old = baseline(mode)
    slots = []
    pad = set()
    for row, delta in zip(rows, saved, strict=True):
        h = row['start']
        prior = old.get(h, {}) | delta
        for key in ('start', 'code', 'fields', 'imports', 'calls'):
            require(json.loads(json.dumps(row[key])) == prior[key], 'caller drift '+hex(h))
        frame(node, row, h)
        ob, i = objects[row['unit']], row['section']
        require(ob.section(i).hex() == row['code'], 'caller section')
        for t, (k, s, a) in sorted(ob.relocations(i).items()):
            addr = im.operand(h, t)
            if k == 9 and local(im.pointers.get(addr, 0)):
                require(a == -4 and not ob.syms[s][2] and ob.symbol(s) not in index, 'GOT import')
                slots.append((h, t, addr, ob.symbol(s)))
            if k == 2 and addr == 0x24a7c50:
                q, j, v, n = definition(ob, s, index)
                require(a == -4 and n == 19 and v == 0, 'Display definition')
                pad.add((q, j))
    if mode == 'rmp':
        arguments({r['start']:r for r in rows}, im)
        require(pad, 'missing Display')
        for q, j in pad:
            (t, (k, s, a)), = q.relocations(j).items()
            require((t, k, a) == (15, 9, -4) and not q.syms[s][2], 'pad import')
            code = q.section(j)
            require(code[:15] == im.at(0x24a7c50, 15) and len(code) == 19, 'Display body')
            slots.append((0x24a7c50, t, im.operand(0x24a7c50, t), q.symbol(s)))
    return sorted(set(slots))


def data_ref(ob, s, code_sec, h, n, addr, im, enqueue):
    _, kind, j, v, z = ob.syms[s]
    data = ob.section(j)
    if kind == 3:
        require(v == z == 0, 'partial section')
        z = len(data)
    if not z:
        require(ob.section_name(j) == '.rodata.cst16' and ob.sh[j][9] == 16 and v % 16 == 0, 'constant')
        z = 16
    raw = data[v:v+z]
    require(0 < z == len(raw), 'data extent')
    rel = ob.relocations(j)
    if not rel:
        require(raw == im.at(addr, z), 'literal mismatch')
        return ('bytes', raw.hex())
    require(v == 0 and len(data) == z, 'relocated record')
    if all(k == 2 for k, _, _ in rel.values()):
        require(sorted(rel) == [0, 4, 8, 12] and raw == bytes(16), 'dispatch shape')
        offsets = []
        for t, (_, sym, a) in sorted(rel.items()):
            _, _, sec, base, _ = ob.syms[sym]
            off = base + a - t
            require(sec == code_sec and 0 <= off < n, 'dispatch bounds')
            offsets.append(off)
        placed = b''.join(struct.pack('<i', h+x-addr) for x in offsets)
        require(placed == im.at(addr, z) and unwind.flip(placed, z-1) != im.at(addr, z), 'dispatch')
        return ('dispatch', offsets)
    require(raw == im.at(addr, z), 'record before relocation')
    if z == 24:
        (t, (k, sym, a)), = rel.items()
        _, _, sec, base, _ = ob.syms[sym]
        size = int.from_bytes(raw[8:16], 'little')
        text = ob.section(sec)[base+a:base+a+size]
        path = im.pointers[addr]
        require((t, k) == (0, 1) and len(text) == size and text.startswith(b'/rustc/')
                and im.at(path, size) == text, 'location')
        return ('location', raw.hex(), hex(path), text.decode())
    require((z, sorted(rel)) in [(48, [0, 24, 32, 40]), (32, [24])], 'vtable layout')
    methods = []
    for t, (k, sym, a) in sorted(rel.items()):
        require(k == 1 and a == 0, 'method pointer')
        pointer = im.pointers[addr+t]
        enqueue(ob, sym, pointer)
        methods.append((t, hex(pointer)))
    return ('vtable', raw.hex(), methods)


def body(ob, i, v, n, h, im, node):
    code, mask = ob.body(i, v, n)
    target = im.body(h)
    require(v == 0 and n == len(target) == len(ob.section(i)), 'extent '+hex(h))
    fields = [dict(offset=t, kind=k, width=4, addend=a) for t, (k, s, a) in sorted(ob.relocations(i).items())]
    require(mask == tuple((f['offset'], 4) for f in fields), 'mask')
    metric = compare(code, target, fields)
    require(metric['relocation_qualified'] and
            not compare(unwind.flip(code, 0), target, fields)['relocation_qualified'], 'opcode')
    fr = ob.frame(i, v)
    sh, start, end, (cie, _), back = ob._sites[i, v]
    row = dict(start=h, fde_offset=start, cie_offset=back, fde=ob.section(sh)[start:end].hex(),
               cie=cie.hex(), personality=fr['personality'], lsda=fr['lsda'].hex() if fr['lsda'] else None)
    frame(node, row, h)
    require(fr['range'] == n and node.fdes[h]['end'] == im.ends[h], 'FDE extent')
    if fr['lsda']:
        lsda, base = ob.place(ob.relocations(sh)[start+17])
        require(not ob.relocations(lsda) and ob.section(lsda)[base:base+len(fr['lsda'])] == fr['lsda'],
                'LSDA fixups')
    return code, fields, metric, row


def follow(root, mode, im, node):
    deps = root/mode/rust.TRIPLE/'release/deps'
    libs = {}
    for crate in ('alloc', 'core'):
        path, = deps.glob('family_b_bin-*.'+crate+'-*.rcgu.o.rcgu.o')
        obj = uw.Object(path.read_bytes())
        libs[obj] = crate
        print(mode, crate, digest(obj.data))
    index = exports(libs)
    todo, seen, slots, by_def = [], {}, {}, {}

    def add(h, key):
        require(local(h) and h in im.ends and by_def.setdefault(key, h) == h, 'split definition')
        if h not in seen:
            seen[h] = key
            todo.append(h)
        require(seen[h] == key, 'conflicting definitions')

    def enqueue(ob, s, h):
        add(h, definition(ob, s, index))

    def got(name, addr):
        require(slots.setdefault(name, addr) == addr, 'GOT disagreement')
        return im.pointers.get(addr, 0)

    roots = seeds(root, mode, im, node, deps)
    require(len(roots) == (35 if mode == 'rmp' else 39), 'caller count')
    for h, t, addr, name in roots:
        dest = got(name, addr)
        key, = index[name]
        add(dest, key)
        print(mode, 'caller', hex(h), t, hex(addr), hex(dest), name)
    print(mode, 'roots', len(roots), len(todo))
    results = {}
    for h in todo:
        ob, i, v, n = seen[h]
        code, fields, metric, row = body(ob, i, v, n, h, im, node)
        names, = [names for names, j, w, z in ob.functions() if (j, w, z) == (i, v, n)]
        print(mode, hex(h), libs[ob], i, n, metric['raw_equal_bytes'], metric['non_relocation_bytes'],
              digest(code), digest(im.body(h)), row['cie'], row['fde'], row['lsda'], *names)
        refs = []
        for t, (k, s, a) in sorted(ob.relocations(i).items()):
            require(k in (2, 4, 9) and a == -4 and code[t:t+4] == bytes(4), 'relocation')
            addr = im.operand(h, t)
            name = ob.symbol(s)
            dest = got(name, addr) if k == 9 else addr
            if dest in im.ends and local(dest):
                enqueue(ob, s, dest)
                ref = ('code', hex(dest))
            elif k == 2:
                ref = data_ref(ob, s, i, h, n, addr, im, enqueue)
            else:
                require(not ob.syms[s][2] and name not in index and not local(dest), 'unresolved')
                if k == 4:
                    require(name == '_Unwind_Resume' and addr == 0x63f0a50
                            and im.operand(addr, 2) == 0x64ee178, 'PLT')
                if not dest:
                    require((addr, name) == (0x64df508, 'memcpy'), 'import')
                ref = ('external', hex(dest), name)
            refs.append((t, k, hex(addr), ref))
            print(' ', t, k, hex(addr), *ref)
        results[h] = (code, fields, metric, refs)
    require(len(results) == (28 if mode == 'rmp' else 15), 'definition count')
    return results


def controls(rows, im, node):
    # The two Display shims share the same GOT slot and all fixed bytes.
    code, fields, _, _ = rows[0x1687590]
    for addr in (0x1687590, 0x24a7c50):
        require(compare(code, im.body(addr), fields)['relocation_qualified']
                and im.operand(addr, 15) == 0x64df720, 'Display duplicate')
    for h, t in ((0x1680bd0, 27), (0x1680c30, 35)):
        code, fields, _, _ = rows[h]
        swapped = bytearray(im.body(h))
        struct.pack_into('<i', swapped, t, 0x24a7c50-h-t-4)
        require(compare(code, bytes(swapped), fields)['relocation_qualified']
                and im.operand(h, t) == 0x1687590 and swapped != im.body(h), 'Display binding')
        print('masked swap', hex(h), t, '0x24a7c50 rejected, expected 0x1687590')
    # Check both sides of the fmt::write call and the String method selection.
    outer, write = 0x141e3a0, 0x1680500
    vt = im.operand(outer, 272)
    require(im.at(outer+269, 3) == bytes.fromhex('488d35') and vt == 0x63f3d50
            and im.at(outer+276, 12) == bytes.fromhex('488d7dc04c89fa4c89f1ff15')
            and im.pointers[im.operand(outer, 288)] == write, 'writer ABI')
    require(im.at(write+52, 8) == bytes.fromhex('488b4e1848894da8')
            and all(im.at(write+t, 3) == bytes.fromhex('ff55a8') for t in (117, 196))
            and im.at(write+398, 4) == bytes.fromhex('488b4618')
            and im.at(write+425, 2) == bytes.fromhex('ffe0'), 'writer dispatch')
    string, char = im.pointers[vt+24], im.pointers[vt+32]
    require((string, char) == (0x141e8f0, 0x141e7e0)
            and (len(rows[char][0]), len(im.body(string))) == (263, 97),
            'writer method')
    sites = node.frame(outer)['sites']
    require(list(map(tuple, sites)) == [(0, 269, 0, 0), (269, 94, 376, 0), (363, 45, 0, 0)], 'cleanup range')
    print('writer', hex(vt), '+24', hex(string), '+32', hex(char), 'sites', sites)
    sites = node.frame(0x1680d00)['sites']
    require(list(map(tuple, sites)) == [(35, 10, 47, 1)], 'panic cleanup')
    print('panic_nounwind_fmt sites', sites)


def summary(rows):
    print('FDEs', len(rows), 'unique bodies', len({v[0] for v in rows.values()}),
          'bytes/raw/fixed', *(sum(v[2][k] for v in rows.values()) for k in
          ('bytes', 'raw_equal_bytes', 'non_relocation_bytes')))
    print('fields', sorted(Counter((k, ref[0]) for _, _, _, refs in rows.values()
                                   for t, k, addr, ref in refs).items()))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('rmp', type=Path)
    parser.add_argument('json', type=Path)
    args = parser.parse_args()
    im = rust.Image(rust.NODE.read_bytes())
    node = uw.Image(im.data, uw.TARGET_NAMES)
    print('target', rust.SHA)
    all_rows = {}
    for mode in ('rmp', 'json'):
        results = follow(getattr(args, mode), mode, im, node)
        summary(results)
        for h, row in results.items():
            require(all_rows.setdefault(h, row) == row, 'cross-build disagreement')
    require(len(all_rows) == 29 and sum(len(r[1]) for r in all_rows.values()) == 69, 'union')
    controls(all_rows, im, node)
    summary(all_rows)
