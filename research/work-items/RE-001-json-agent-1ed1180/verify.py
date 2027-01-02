"""RE-001 #3914. Compare two AgentTracker JSON code-generation contexts."""
from collections import Counter, defaultdict
import json
import re
from pathlib import Path
import struct
import sys
import capstone

sys.path.insert(0, 'research/work-items/RE-001-agent-seq-180fd00')
from check import (c, edge, fde_extents, helper, imports, objects, relocs, resolve,
                   select, sha, unwind, FIELDS)

HERE = Path(__file__).resolve().parent
A, B = 0x1ed1180, 0x40b9cd0
MAPS = [0x1e363c0, 0x1e2c090, 0x1e30f40, 0x1e2e860, 0x1e33cd0]
UPPER = [0x3fbd7c0, 0x3fc49c0, 0x3fcbb30, 0x3fd0ff0, 0x3fcbe40]
GOT = {0x64e1c98: 0x5c9fd80, 0x64e08f8: 0x5c56b60, 0x64df4a0: 0x635de30, 0x64df520: 0x1681da0,
       0x64df848: 0x1681e40, 0x64df4c0: 0x1680cab}


def reader(path):
    objs = objects(path)
    obj, fn = select(objs, 'serde_json')
    name = c.demangle([fn[0]])[0]
    if not ('StrRead' in name and 'deserialize_struct' in name):
        raise AssertionError()
    return objs, obj, fn


def direct(t, a, objs, obj, fn, aligned=True):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    body = t.read(a, t.fde[a]-a)
    calls = defaultdict(list)
    tls = []
    end = a
    for ins in md.disasm(body, a):
        end = ins.address + ins.size
        if ins.mnemonic == 'mov' and ins.op_str == 'rbx, 0xfffffffffffffbb0':
            tls.append(hex(ins.address))
        if ins.mnemonic == 'call' and ins.op_str.startswith('0x'):
            dst = int(ins.op_str, 16)
            if dst in t.fde:
                edge(t, a, ins.address, dst)
                calls[dst].append(hex(ins.address))
            else:
                if not (dst == 0x63f0a50):
                    raise AssertionError()
    if not (end == t.fde[a]):
        raise AssertionError()
    if not (len(tls) == (1 if a == A else 5)):
        raise AssertionError()
    if not (sum(k == 22 for _, k, _, _ in fn[2]) == (len(tls) if aligned else 1)):
        raise AssertionError()
    matches, missing = {}, []
    groups = defaultdict(list)
    for x, k, sym, d in fn[2]:
        if k == 4 and sym.name != '_Unwind_Resume':
            if not (d == -4):
                raise AssertionError()
            g = resolve(objs, obj, sym)
            groups[g[0]].append((x, g))
    for instances in groups.values():
        _, g = instances[0]
        if not (all(h[1] == g[1] for _, h in instances)):
            raise AssertionError()
        if aligned:
            targets = {a+x+4+struct.unpack_from('<i', body, x)[0] for x, _ in instances}
            dst, = targets
            if not (sorted(calls[dst]) == sorted(hex(a+x-1) for x, _ in instances)):
                raise AssertionError()
        else:
            # No aligned offsets on the unequal parent. Search only complete
            # direct callees, with a unique match outside their own relocations.
            hits = [p for p in calls if t.fde[p]-p == len(g[1])
                    and helper(t, p, g)['relocation_qualified']]
            if not hits:
                missing.append(dict(symbol=c.demangle([g[0]])[0], size=len(g[1]),
                                    count=len(instances), sha256=sha(g[1])))
                continue
            dst, = hits
        if not (hex(dst) not in matches):
            raise AssertionError()
        rec = helper(t, dst, g)
        rec.update(target_sites=calls[dst], source_fields=[x for x, _ in instances])
        matches[hex(dst)] = rec
    maps = MAPS if a == A else UPPER
    for dst, ty in zip(maps, ['MainAgent', 'Extras', 'User', 'NonceSet', 'BTreeSet']):
        r = matches[hex(dst)]
        if not (len(r['target_sites']) == len(r['source_fields']) == 2):
            raise AssertionError()
        if not (ty in r['symbol'] and 'Pairs<' in r['symbol'] and r['relocation_qualified']):
            raise AssertionError()
    if aligned and a == B:
        if not (len(calls) == len(matches) == 30 and not missing):
            raise AssertionError()
        if not ([p for p, r in matches.items() if not r.get('relocation_qualified')] == ['0x3ef1a90']):
            raise AssertionError()
        if not (matches['0x3ef1a90']['source_size'] == 207 and t.fde[0x3ef1a90]-0x3ef1a90 == 102):
            raise AssertionError()
        if not (matches['0x3f13310']['target_sites'] == ['0x40bbb2c']):
            raise AssertionError()
    elif a == A:
        if not (len(calls) == len(matches) == 31 and not missing):
            raise AssertionError()
        if not ([p for p, r in matches.items() if not r.get('relocation_qualified')] == ['0x1d75420']):
            raise AssertionError()
        if not (matches['0x1d75420']['source_size'] == 207 and t.fde[0x1d75420]-0x1d75420 == 102):
            raise AssertionError()
    else:
        if not (len(calls) == 30 and len(matches) == 29):
            raise AssertionError()
        if not ({hex(p) for p in calls} - matches.keys() == {'0x3ef1a90'}):
            raise AssertionError()
        if not (len(calls[0x3ef1a90]) == 13 and t.fde[0x3ef1a90]-0x3ef1a90 == 102):
            raise AssertionError()
        if not (len(missing) == 2 and any('peek_error' in m['symbol'] and m['size'] == 207 for m in missing)):
            raise AssertionError()
        if not (any('get_or_init_slow' in m['symbol'] for m in missing)):
            raise AssertionError()
        if not (len(matches['0x3f13310']['source_fields']) == 5 and len(calls[0x3f13310]) == 1):
            raise AssertionError()
    return dict(tls_loads=tls, helpers=matches, unmatched=missing, fields=dict(zip(FIELDS, map(hex, maps))))


def operands(t, a, objs, obj, fn, body):
    counts, bad, text = c.operand_check(t, obj, fn, a)
    if not (not bad and counts['jump-table'] == 1):
        raise AssertionError()
    dest = {}
    for x, k, s, d in fn[2]:
        v = struct.unpack_from('<i', body, x)[0]
        if k == 22:
            if not (v == -1104 and body[x-3:x] == bytes.fromhex('48c7c3')):
                raise AssertionError()
            if not ('RandomState' in s.name):
                raise AssertionError()
            dest[x] = v
            continue
        dst = dest[x] = a+x+4+v
        if k == 9:
            if s.name == 'memcpy':
                if not (dst == 0x64df508):
                    raise AssertionError()
            else:
                if not (GOT[dst] == t.rel[dst] and GOT[dst] in t.fde):
                    raise AssertionError()
        elif k == 4:
            if not (dst in t.fde or (dst == 0x63f0a50 and s.name == '_Unwind_Resume')):
                raise AssertionError()
        else:
            if not (k == 2):
                raise AssertionError()
    data = {}
    offsets = {} if a == A else dict(zip(
        [4301, 4349, 4364, 5197, 5204, 8512, 9987, 10000, 10013, 10062, 10080],
        [7768, 4411, 4426, 5298, 5305, 8613, 10173, 10211, 10224, 10276, 10300]))
    def field(index):
        return offsets.get(index, index)
    for x, slot in [(4301, 0), (4349, 0), (5197, 0), (5204, 24), (8512, 24)]:
        [(sym, add)] = [(s, d) for off, k, s, d in fn[2] if off == field(x) and k == 2]
        i, off, _ = obj.referent(sym, add+4)
        raw = obj.bytes(i)
        if not (off == 0 and raw == t.read(dest[field(x)], len(raw))):
            raise AssertionError()
        k, s, d = obj.relocs[i][slot]
        if not (k == 1):
            raise AssertionError()
        ptr = t.rel[dest[field(x)]+slot]
        if x in (4349, 5197):
            b = b'\xff'*16 if x == 4349 else b'struct AgentTracker with 5 elements'
            if not (t.read(ptr, len(b)) == b == obj.bytes(s['st_shndx'])[d:d+len(b)]):
                raise AssertionError()
        else:
            if not (ptr in t.fde):
                raise AssertionError()
        data[hex(dest[field(x)])] = dict(raw=raw.hex(), pointer=hex(ptr))
        if x in (4301, 8512):
            r = helper(t, ptr, resolve(objs, obj, s))
            if not (r['relocation_qualified']):
                raise AssertionError()
            data[hex(dest[field(x)])]['referent'] = r
        if x == 5204:
            if not (ptr == 0x5c4f180 and 'Expected' in c.demangle([s.name])[0]):
                raise AssertionError()
    for x, suffix, line, column in [(9987, b'/src/read.rs', 570, 9), (10000, b'/src/de.rs', 1849, 17),
                                    (10013, b'/src/de.rs', 1838, 17),
                                    (10062, b'/src/raw/mod.rs', 2489, 9), (10080, b'/src/raw/mod.rs', 169, 43)]:
        addr = dest[field(x)]
        n, l, col = struct.unpack('<QII', t.read(addr+8, 16))
        if not ((l, col) == (line, column) and t.read(t.rel[addr], n).endswith(suffix)):
            raise AssertionError()
        data[hex(addr)] = dict(target_suffix=suffix.decode(), line=l, column=col)
        if x <= 10013:
            [(sym, add)] = [(s, d) for off, k, s, d in fn[2] if off == field(x) and k == 2]
            i, off, _ = obj.referent(sym, add+4)
            sl, sc = struct.unpack_from('<II', obj.bytes(i), off+16)
            if not ((sl, sc) == (597 if x == 9987 else l, col)):
                raise AssertionError()
            data[hex(addr)]['source_line'] = sl
    if not (dest[field(4364)] == dest[field(4349)]+16):
        raise AssertionError()
    return dict(counts=dict(counts), constants=[b.hex() for b in text], descriptors=data,
                destinations={str(x): hex(v) for x, v in dest.items()})


def compare(t, a, frame, path, offset):
    objs, obj, fn = reader(path)
    n = len(fn[1])
    if not (frame['end'] == t.fde[a] == a+n):
        raise AssertionError()
    body = t.read(a, n)
    rows = relocs(fn)
    result = c.byte_progress.compare(fn[1], body, rows)
    if not (result['relocation_qualified'] and len(rows) == (195 if a == A else 196)):
        raise AssertionError()
    result.update(direct(t, a, objs, obj, fn))
    result.update(operands(t, a, objs, obj, fn, body))
    result.update(unwind=unwind(t, obj, fn, frame), symbol=c.demangle([fn[0]])[0])
    masked = {r["offset"]+b for r in rows for b in range(4)}
    last = max(set(range(n))-masked)
    tls = next(r['offset']-3 for r in rows if r['type'] == 22)
    for i in (0, tls, last):
        bad = bytearray(body)
        bad[i] ^= 1
        try:
            if not (not c.byte_progress.compare(fn[1], bad, rows)['relocation_qualified']):
                raise AssertionError()
        except ValueError as exc:
            if not (i == tls and 'Relaxation bytes' in str(exc)):
                raise AssertionError()
    for bad in (body[:-1], body+b'\0'):
        try:
            c.byte_progress.compare(fn[1], bad, rows)
        except ValueError as exc:
            if not ('extent' in str(exc)):
                raise AssertionError()
        else:
            raise AssertionError('extent')
    if not (not c.byte_progress.compare(fn[1], body, rows[1:])['relocation_qualified']):
        raise AssertionError()
    x = rows[0]['offset']
    bad = bytearray(body)
    bad[x] ^= 1
    if not (c.byte_progress.compare(fn[1], bad, rows)['relocation_qualified']):
        raise AssertionError()
    if not (a+x+4+struct.unpack_from('<i', bad, x)[0] != int(result['destinations'][str(x)], 16)):
        raise AssertionError()
    # LLVM module numbers in promoted symbol names vary with line-table paths.
    # Keep distinct module identities in order of first use. No byte changes.
    ids = {}
    for row in rows:
        row['symbol'] = re.sub(r'\.llvm\.\d+$',
                               lambda m: '.llvm.module' + str(ids.setdefault(m[0], len(ids))),
                               row['symbol'])
    w = dict(start=a, end=a+n, component='l1-shared', dependency=None, offset=offset,
             symbol='AgentTracker JSON StrRead with five SeqMaps and ordered pending removals ' + hex(a),
             body_sha256=sha(fn[1]), target_body_sha256=sha(body),
             raw_equal_bytes=result['raw_equal_bytes'], relocations=rows)
    return w, result, fn[1]


def build(t, frames, root):
    w, lower, first = compare(t, A, frames[A], root/'owned', 0)
    path = root.parent/'trialselc'
    v, higher, second = compare(t, B, frames[B], path, len(first))
    [std] = [c.Obj(p) for p in path.glob('seq_bin.std-*.rcgu.o.rcgu.o')]
    for addr, name in [(0x5c9fd80, 'hashmap_random_keys'), (0x5c9fdb0, 'getrandom')]:
        [g] = [g for g in std.funcs if g[0].startswith('_RNvNtNtNt') and name in g[0]]
        rec = helper(t, addr, g)
        if not (rec['relocation_qualified']):
            raise AssertionError()
        higher[name] = rec
    edge(t, 0x5c9fd80, 0x5c9fd9d, 0x5c9fdb0)
    if not (list(higher['destinations'].values()).count('0x64e1c98') == 5):
        raise AssertionError()
    control = reader(root/'pending')[2]
    if not (len(control[1]) == 11642):
        raise AssertionError()
    upper = reader(root/'upper')
    other = direct(t, B, *upper, aligned=False)
    if not (len(upper[2][1]) == 11690 and t.fde[B]-B == 11895):
        raise AssertionError()
    other.update(start=B, end=t.fde[B], source_size=len(upper[2][1]), source_sha256=sha(upper[2][1]),
                 target_sha256=sha(t.read(B,t.fde[B]-B)))
    return dict(target_sha256=c.SHA, windows=[w, v], windows_total=2, bytes_total=len(first)+len(second),
                raw_equal_bytes=w['raw_equal_bytes']+v['raw_equal_bytes'], lower=lower, upper=higher,
                control=other, transparent=dict(length=len(control[1]), sha256=sha(control[1]))), first+second


def main():
    t = c.Target()
    imports(t)
    for caller, site in [(0x1d7f620, 0x1d81d5f), (0x1f2bd40, 0x1f2c2fd)]:
        edge(t, caller, site, A)
    edge(t, 0x3efb050, 0x3efd76b, B)
    edge(t, 0x40908e0, 0x4090ec9, B)
    frame = {f['start']: f for f in fde_extents.eh_frame_records(t.raw)[1] if f['start'] in (A, B)}
    roots = [Path(p).resolve()/'json_agent' for p in sys.argv[1:3]]
    if not (roots[0] != roots[1]):
        raise AssertionError()
    doc, pool = build(t, frame, roots[0])
    if not ((doc, pool) == build(t, frame, roots[1])):
        raise AssertionError()
    print('node115', c.SHA, 'transparent', doc['transparent'])
    for key in ('lower', 'upper', 'control'):
        r = doc[key]
        if key != 'control':
            print(key, r['bytes'], 'raw', r['raw_equal_bytes'], 'outside fields',
                  r['non_relocation_bytes'], 'LSDA', len(r['unwind']['lsda_hex'])//2)
        for dst, h in doc[key]['helpers'].items():
            print(key, dst, h['source_size'], h['target_size'], h.get('non_relocation_bytes'),
                  len(h['source_fields']), len(h['target_sites']))
    for name, data in [('bodies.bin', pool), ('census.json', (json.dumps(doc, indent=1, sort_keys=True)+'\n').encode())]:
        if '--write' in sys.argv:
            (HERE/name).write_bytes(data)
        if not ((HERE/name).read_bytes() == data):
            raise AssertionError()
    c.HERE = HERE
    c.verify()


if __name__ == '__main__':
    main()
