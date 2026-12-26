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
    assert 'StrRead' in name and 'deserialize_struct' in name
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
                assert dst == 0x63f0a50
    assert end == t.fde[a]
    assert len(tls) == (1 if a == A else 5)
    assert sum(k == 22 for _, k, _, _ in fn[2]) == (len(tls) if aligned else 1)
    matches, missing = {}, []
    groups = defaultdict(list)
    for x, k, sym, d in fn[2]:
        if k == 4 and sym.name != '_Unwind_Resume':
            assert d == -4
            g = resolve(objs, obj, sym)
            groups[g[0]].append((x, g))
    for instances in groups.values():
        _, g = instances[0]
        assert all(h[1] == g[1] for _, h in instances)
        if aligned:
            targets = {a+x+4+struct.unpack_from('<i', body, x)[0] for x, _ in instances}
            dst, = targets
            assert sorted(calls[dst]) == sorted(hex(a+x-1) for x, _ in instances)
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
        assert hex(dst) not in matches
        rec = helper(t, dst, g)
        rec.update(target_sites=calls[dst], source_fields=[x for x, _ in instances])
        matches[hex(dst)] = rec
    maps = MAPS if a == A else UPPER
    for dst, ty in zip(maps, ['MainAgent', 'Extras', 'User', 'NonceSet', 'BTreeSet']):
        r = matches[hex(dst)]
        assert len(r['target_sites']) == len(r['source_fields']) == 2
        assert ty in r['symbol'] and 'Pairs<' in r['symbol'] and r['relocation_qualified']
    if aligned and a == B:
        assert len(calls) == len(matches) == 30 and not missing
        assert [p for p, r in matches.items() if not r.get('relocation_qualified')] == ['0x3ef1a90']
        assert matches['0x3ef1a90']['source_size'] == 207 and t.fde[0x3ef1a90]-0x3ef1a90 == 102
        assert matches['0x3f13310']['target_sites'] == ['0x40bbb2c']
    elif a == A:
        assert len(calls) == len(matches) == 31 and not missing
        assert [p for p, r in matches.items() if not r.get('relocation_qualified')] == ['0x1d75420']
        assert matches['0x1d75420']['source_size'] == 207 and t.fde[0x1d75420]-0x1d75420 == 102
    else:
        assert len(calls) == 30 and len(matches) == 29
        assert {hex(p) for p in calls} - matches.keys() == {'0x3ef1a90'}
        assert len(calls[0x3ef1a90]) == 13 and t.fde[0x3ef1a90]-0x3ef1a90 == 102
        assert len(missing) == 2 and any('peek_error' in m['symbol'] and m['size'] == 207 for m in missing)
        assert any('get_or_init_slow' in m['symbol'] for m in missing)
        assert len(matches['0x3f13310']['source_fields']) == 5 and len(calls[0x3f13310]) == 1
    return dict(tls_loads=tls, helpers=matches, unmatched=missing, fields=dict(zip(FIELDS, map(hex, maps))))


def operands(t, a, objs, obj, fn, body):
    counts, bad, text = c.operand_check(t, obj, fn, a)
    assert not bad and counts['jump-table'] == 1
    dest = {}
    for x, k, s, d in fn[2]:
        v = struct.unpack_from('<i', body, x)[0]
        if k == 22:
            assert v == -1104 and body[x-3:x] == bytes.fromhex('48c7c3')
            assert 'RandomState' in s.name
            dest[x] = v
            continue
        dst = dest[x] = a+x+4+v
        if k == 9:
            if s.name == 'memcpy':
                assert dst == 0x64df508
            else:
                assert GOT[dst] == t.rel[dst] and GOT[dst] in t.fde
        elif k == 4:
            assert dst in t.fde or (dst == 0x63f0a50 and s.name == '_Unwind_Resume')
        else:
            assert k == 2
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
        assert off == 0 and raw == t.read(dest[field(x)], len(raw))
        k, s, d = obj.relocs[i][slot]
        assert k == 1
        ptr = t.rel[dest[field(x)]+slot]
        if x in (4349, 5197):
            b = b'\xff'*16 if x == 4349 else b'struct AgentTracker with 5 elements'
            assert t.read(ptr, len(b)) == b == obj.bytes(s['st_shndx'])[d:d+len(b)]
        else:
            assert ptr in t.fde
        data[hex(dest[field(x)])] = dict(raw=raw.hex(), pointer=hex(ptr))
        if x in (4301, 8512):
            r = helper(t, ptr, resolve(objs, obj, s))
            assert r['relocation_qualified']
            data[hex(dest[field(x)])]['referent'] = r
        if x == 5204:
            assert ptr == 0x5c4f180 and 'Expected' in c.demangle([s.name])[0]
    for x, suffix, line, column in [(9987, b'/src/read.rs', 570, 9), (10000, b'/src/de.rs', 1849, 17),
                                    (10013, b'/src/de.rs', 1838, 17),
                                    (10062, b'/src/raw/mod.rs', 2489, 9), (10080, b'/src/raw/mod.rs', 169, 43)]:
        addr = dest[field(x)]
        n, l, col = struct.unpack('<QII', t.read(addr+8, 16))
        assert (l, col) == (line, column) and t.read(t.rel[addr], n).endswith(suffix)
        data[hex(addr)] = dict(target_suffix=suffix.decode(), line=l, column=col)
        if x <= 10013:
            [(sym, add)] = [(s, d) for off, k, s, d in fn[2] if off == field(x) and k == 2]
            i, off, _ = obj.referent(sym, add+4)
            sl, sc = struct.unpack_from('<II', obj.bytes(i), off+16)
            assert (sl, sc) == (597 if x == 9987 else l, col)
            data[hex(addr)]['source_line'] = sl
    assert dest[field(4364)] == dest[field(4349)]+16
    return dict(counts=dict(counts), constants=[b.hex() for b in text], descriptors=data,
                destinations={str(x): hex(v) for x, v in dest.items()})


def compare(t, a, frame, path, offset):
    objs, obj, fn = reader(path)
    n = len(fn[1])
    assert frame['end'] == t.fde[a] == a+n
    body = t.read(a, n)
    rows = relocs(fn)
    result = c.byte_progress.compare(fn[1], body, rows)
    assert result['relocation_qualified'] and len(rows) == (195 if a == A else 196)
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
            assert not c.byte_progress.compare(fn[1], bad, rows)['relocation_qualified']
        except ValueError as exc:
            assert i == tls and 'Relaxation bytes' in str(exc)
    for bad in (body[:-1], body+b'\0'):
        try:
            c.byte_progress.compare(fn[1], bad, rows)
        except ValueError as exc:
            assert 'extent' in str(exc)
        else:
            raise AssertionError('extent')
    assert not c.byte_progress.compare(fn[1], body, rows[1:])['relocation_qualified']
    x = rows[0]['offset']
    bad = bytearray(body)
    bad[x] ^= 1
    assert c.byte_progress.compare(fn[1], bad, rows)['relocation_qualified']
    assert a+x+4+struct.unpack_from('<i', bad, x)[0] != int(result['destinations'][str(x)], 16)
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
        assert rec['relocation_qualified']
        higher[name] = rec
    edge(t, 0x5c9fd80, 0x5c9fd9d, 0x5c9fdb0)
    assert list(higher['destinations'].values()).count('0x64e1c98') == 5
    control = reader(root/'pending')[2]
    assert len(control[1]) == 11642
    upper = reader(root/'upper')
    other = direct(t, B, *upper, aligned=False)
    assert len(upper[2][1]) == 11690 and t.fde[B]-B == 11895
    other.update(start=B, end=t.fde[B], source_size=len(upper[2][1]), source_sha256=sha(upper[2][1]),
                 target_sha256=sha(t.read(B,t.fde[B]-B)))
    return dict(target_sha256=c.SHA, windows=[w, v], windows_total=2, bytes_total=len(first)+len(second),
                raw_equal_bytes=w['raw_equal_bytes']+v['raw_equal_bytes'], lower=lower, upper=higher,
                control=other, transparent=dict(length=len(control[1]), sha256=sha(control[1]))), first+second


EXPECTED_PLAN_JSON_EXACT = {'prefix': 'node115-agent-json-147-'}

def plan_json_exact_mismatch(value):
    return None if value == EXPECTED_PLAN_JSON_EXACT else 'plan.json'

EXPECTED_OFFLINE_LOG_EXACT = ["node115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 transparent {'length': 11642, 'sha256': '24975e5885504402c15576e73964cade5e734e0928a6dbce29360f0fc40df643'}", 'lower 11662 raw 10913 outside fields 10879 LSDA 444', 'lower 0x1d75420 207 102 None 13 13', 'lower 0x1db9350 355 355 343 1 1', 'lower 0x1d75560 1516 1516 1456 1 1', 'lower 0x1e2c090 984 984 872 2 2', 'lower 0x1e30f40 687 687 583 2 2', 'lower 0x1e363c0 685 685 581 2 2', 'lower 0x1e33cd0 882 882 754 2 2', 'lower 0x1da4fa0 328 328 280 2 2', 'lower 0x1e2e860 851 851 739 2 2', 'lower 0x1d9a6f0 285 285 253 2 2', 'lower 0x1dbe700 303 303 291 5 5', 'lower 0x1d77cf0 256 256 236 1 1', 'lower 0x1daeb80 242 242 222 2 2', 'lower 0x2e31fb0 134 134 114 7 7', 'lower 0x1d77b70 179 179 159 1 1', 'lower 0x1daf500 1259 1259 1087 1 1', 'lower 0x29af3c0 45 45 37 5 5', 'lower 0x2a34910 156 156 120 2 2', 'lower 0x1d98410 352 352 320 4 4', 'lower 0x1d93b70 172 172 144 4 4', 'lower 0x2cf1300 82 82 66 2 2', 'lower 0x23259b0 70 70 66 1 1', 'lower 0x1d76fd0 775 775 739 1 1', 'lower 0x2cf8390 85 85 69 1 1', 'lower 0x26a0430 83 83 79 1 1', 'lower 0x1d96c00 124 124 116 1 1', 'lower 0x1db8ae0 247 247 215 3 3', 'lower 0x1d93ab0 180 180 152 3 3', 'lower 0x1d9cfc0 229 229 221 2 2', 'lower 0x1d94790 85 85 65 4 4', 'lower 0x1da2150 300 300 252 1 1', 'upper 11895 raw 11120 outside fields 11096 LSDA 436', 'upper 0x3ef1a90 207 102 None 13 13', 'upper 0x3f479f0 355 355 343 1 1', 'upper 0x3ef1b00 1516 1516 1456 1 1', 'upper 0x3fc49c0 1025 1025 909 2 2', 'upper 0x3fcbb30 776 776 664 2 2', 'upper 0x3fbd7c0 774 774 662 2 2', 'upper 0x3fcbe40 946 946 814 2 2', 'upper 0x3f2fcc0 328 328 280 2 2', 'upper 0x3fd0ff0 931 931 815 2 2', 'upper 0x3f237d0 285 285 253 2 2', 'upper 0x3f4cb30 303 303 291 5 5', 'upper 0x3ef3560 256 256 236 1 1', 'upper 0x3f38b20 206 206 186 2 2', 'upper 0x46f32c0 134 134 114 7 7', 'upper 0x3ef34a0 179 179 159 1 1', 'upper 0x3f3c7e0 1275 1275 1103 1 1', 'upper 0x3ed7fa0 156 156 120 2 2', 'upper 0x3f21350 351 351 319 4 4', 'upper 0x3f1c500 172 172 144 4 4', 'upper 0x45a8f80 82 82 66 2 2', 'upper 0x3da5320 70 70 66 1 1', 'upper 0x3f13310 45 45 37 1 1', 'upper 0x3ef2ab0 775 775 739 1 1', 'upper 0x4671240 85 85 69 1 1', 'upper 0x3f462e0 247 247 215 3 3', 'upper 0x3f1c440 180 180 152 3 3', 'upper 0x3f1fbc0 124 124 116 1 1', 'upper 0x3f26b00 228 228 220 2 2', 'upper 0x3f1d440 123 123 99 4 4', 'upper 0x3f2c520 300 300 252 1 1', 'control 0x3f479f0 355 355 343 1 1', 'control 0x3ef1b00 1516 1516 1456 1 1', 'control 0x3fc49c0 1025 1025 909 2 2', 'control 0x3fcbb30 776 776 664 2 2', 'control 0x3fbd7c0 774 774 662 2 2', 'control 0x3fcbe40 946 946 814 2 2', 'control 0x3f2fcc0 328 328 280 2 2', 'control 0x3fd0ff0 931 931 815 2 2', 'control 0x3f237d0 285 285 253 2 2', 'control 0x3f4cb30 303 303 291 5 5', 'control 0x3ef3560 256 256 236 1 1', 'control 0x3f38b20 206 206 186 2 2', 'control 0x46f32c0 134 134 114 7 7', 'control 0x3ef34a0 179 179 159 1 1', 'control 0x3f3c7e0 1275 1275 1103 1 1', 'control 0x3f13310 45 45 37 5 1', 'control 0x3ed7fa0 156 156 120 2 2', 'control 0x3f21350 351 351 319 4 4', 'control 0x3f1c500 172 172 144 4 4', 'control 0x45a8f80 82 82 66 2 2', 'control 0x3da5320 70 70 66 1 1', 'control 0x3ef2ab0 775 775 739 1 1', 'control 0x4671240 85 85 69 1 1', 'control 0x3f1fbc0 124 124 116 1 1', 'control 0x3f462e0 247 247 215 3 3', 'control 0x3f1c440 180 180 152 3 3', 'control 0x3f26b00 228 228 220 2 2', 'control 0x3f1d440 123 123 99 4 4', 'control 0x3f2c520 300 300 252 1 1']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if plan_json_exact_mismatch(_exact_json.load(open(_exact_dir / 'plan.json'))):
        raise AssertionError('plan.json exact mismatch')
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    t = c.Target()
    imports(t)
    for caller, site in [(0x1d7f620, 0x1d81d5f), (0x1f2bd40, 0x1f2c2fd)]:
        edge(t, caller, site, A)
    edge(t, 0x3efb050, 0x3efd76b, B)
    edge(t, 0x40908e0, 0x4090ec9, B)
    frame = {f['start']: f for f in fde_extents.eh_frame_records(t.raw)[1] if f['start'] in (A, B)}
    roots = [Path(p).resolve()/'json_agent' for p in sys.argv[1:3]]
    assert roots[0] != roots[1]
    doc, pool = build(t, frame, roots[0])
    assert (doc, pool) == build(t, frame, roots[1])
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
        assert (HERE/name).read_bytes() == data
    c.HERE = HERE
    c.verify()


if __name__ == '__main__':
    main()
