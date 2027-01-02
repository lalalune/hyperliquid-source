"""RE-001 #3914. Rebuild the Hyperliquidity readers and missing guard."""
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, 'research/work-items/RE-001-agent-seq-180fd00')
from check import c, edge, fde_extents, helper, imports, resolve, sha, unwind

UPPER = 0x402f2f0
RMP, JSON = 0x1a5d780, 0x1eeb790
LABELS = {RMP: 'Hyperliquidity MessagePack any_inner with 3000 ms guard default',
          JSON: 'Hyperliquidity JSON StrRead with 3000 ms guard default',
          UPPER: 'Hyperliquidity JSON StrRead with inline ErrorCode dispatch'}
CALLS = {
    UPPER: [(0x3eeee40, 0x3eeee82), (0x3efb050, 0x3efe00e)],
    RMP: [(0x1850600, 0x1852459), (0x18b9ec0, 0x18b9eea)],
    JSON: [(0x1d72b80, 0x1d72bc2), (0x1d7f620, 0x1d825fb)],
    0x3090750: [(0x2fd7260, 0x2fd90c5), (0x3040c10, 0x3040c3a)],
    0x4a22f10: [(0x4827e70, 0x4829cc9), (0x488d8b0, 0x488d8da)],
}
OPEN = {UPPER: {0x3ef1a90, 0x3c86df0}, JSON: {0x1d75420, 0x2d88950}, 0x3090750: {0x30273d0, 0x3003e70}}
GOT = {0x64e3948: 0x349fdb0, 0x64e3950: 0x34362a0, 0x64dfca8: 0x16815e0,
       0x64df4a0: 0x635de30, 0x64df848: 0x1681e40, 0x64df520: 0x1681da0,
       0x64df4c0: 0x1680cab, 0x64e1268: 0x1567990, 0x64e08f8: 0x5c56b60}


def objects(path):
    return [c.Obj(p) for p in sorted(path.glob('hyp_bin.libhyp.*.rcgu.o.rcgu.o'))]


def readers(objs):
    out = {}
    for o in objs:
        for f in o.funcs:
            if 'Hyperliquidity' not in f[0] or len(f[1]) < 4000:
                continue
            name = c.demangle([f[0]])[0]
            a = JSON if 'serde_json::read::StrRead' in name else RMP
            if not (a == JSON or 'rmp_serde' in name and 'any_inner' in name):
                raise AssertionError()
            if not (a not in out):
                raise AssertionError()
            out[a] = (o, f)
    if not (out.keys() == {RMP, JSON}):
        raise AssertionError()
    return out


def constant(objs, symbol):
    [(o, s)] = [(o, s) for o in objs for s in o.st.get_symbol_by_name(symbol) or []
                if isinstance(s['st_shndx'], int)]
    i, p, n = s['st_shndx'], s['st_value'], s['st_size']
    if not (n and i not in o.relocs):
        raise AssertionError()
    return o.bytes(i)[p:p+n]


def date(t, addr, raw):
    if not (len(raw) == 12 and raw == t.read(addr, 12)):
        raise AssertionError()
    packed, seconds, nanos = struct.unpack('<III', raw)
    if not ((packed >> 13, (packed >> 4) & 511, seconds, nanos) == (1971, 1, 0, 0)):
        raise AssertionError()


def clock(t, root):
    [path] = (root/'calendar/release/deps').glob('node115_base-*.o')
    [base] = [f for f in c.Obj(path).funcs if 'unix_millis' in f[0]
              and c.demangle([f[0]])[0].split('::h')[0] == 'node115_base::time::unix_millis']
    [probe] = [f for f in c.Obj(root/'guard.o').funcs if f[0] == 'timestamp_millis']
    if not (not base[2] and not probe[2] and t.fde[0x1567990] == 0x1567a38):
        raise AssertionError()
    if not (base[1] == probe[1] == t.read(0x1567990, 168)):
        raise AssertionError()
    return sha(probe[1])


def descriptor(t, objs, obj, ref, dst):
    i, p, _ = ref
    raw = obj.bytes(i)
    if not (p == 0 and len(raw) in (16, 24, 32)):
        raise AssertionError()
    [(offset, (kind, sym, add))] = obj.relocs[i].items()
    have = t.read(dst, len(raw))
    target = t.rel[dst+offset]
    if not (kind == 1 and add == 0):
        raise AssertionError()
    if offset == 24:
        if not (raw == have and target in t.fde):
            raise AssertionError()
        name = c.demangle([sym.name])[0]
        if not ('Expected' in name):
            raise AssertionError()
        method = dict(symbol=name, address=hex(target))
        if target != 0x5c4f180:
            fn = resolve(objs, obj, sym)
            method.update(helper(t, target, fn))
            if not (method['relocation_qualified']):
                raise AssertionError()
        return dict(vtable=raw.hex(), method=method)
    if not (offset == 0):
        raise AssertionError()
    size = int.from_bytes(raw[8:16], 'little')
    length = int.from_bytes(have[8:16], 'little')
    ref = obj.referent(sym, 0)
    if ref:
        index, off, _ = ref
        data = obj.bytes(index)[off:off+size]
    else:
        data = constant(objs, sym.name)
    value = t.read(target, length)
    if not (len(data) == size):
        raise AssertionError()
    if data.endswith(b'.rs'):
        suffix = data[data.rindex(b'/src/'):]
        if not (value.endswith(suffix)):
            raise AssertionError()
        loc = struct.unpack_from('<II', raw, 16)
        original = struct.unpack_from('<II', have, 16)
        if not (loc == original or (suffix, loc, original) == (b'/src/read.rs', (597, 9), (570, 9))):
            raise AssertionError()
        return dict(path_suffix=suffix.decode(), source_line_column=loc, target_line_column=original,
                    source_length=size, target_length=length, pointer=hex(target))
    if not (raw == have and data == value):
        raise AssertionError()
    if not (value in (b'failed to fill whole buffer', b'struct Hyperliquidity with 2 elements')):
        raise AssertionError()
    return dict(text=value.decode(), pointer=hex(target))


def compare(t, frames, objs, a, pair):
    obj, f = pair
    n, rows = len(f[1]), c.rows_for(f)
    if not (frames[a]['end'] == t.fde[a] == a + n):
        raise AssertionError()
    body = t.read(a, n)
    result = c.byte_progress.compare(f[1], body, rows)
    if not (result['relocation_qualified']):
        raise AssertionError()
    counts, bad, text = c.operand_check(t, obj, f, a)
    if not (not bad and counts['jump-table'] == (0 if a in (JSON, UPPER) else 3)):
        raise AssertionError()
    if not (all(key in text for key in [b'spot_to_range', b'ensure_order_bucket_guard'])):
        raise AssertionError()
    descriptors = {}
    dest, helpers, slots, constants, defaults = {}, {}, {}, {}, []
    for x, k, s, d in f[2]:
        dst = dest[x] = a+x+4+struct.unpack_from('<i', body, x)[0]
        if not (k in (2, 4, 9)):
            raise AssertionError()
        if k == 4:
            if not (d == -4):
                raise AssertionError()
            if dst == 0x63f0a50:
                if not (s.name == '_Unwind_Resume'):
                    raise AssertionError()
            else:
                g = resolve(objs, obj, s)
                rec = helper(t, dst, g)
                if not (helpers.setdefault(hex(dst), rec) == rec):
                    raise AssertionError()
        if k == 2 and (ref := obj.referent(s, d+4)):
            if ref[0] in obj.relocs and obj.sections[ref[0]].name.startswith('.data.rel.ro'):
                descriptors[hex(dst)] = descriptor(t, objs, obj, ref, dst)
        if k == 2 and not obj.referent(s, d+4):
            if not (d == -4):
                raise AssertionError()
            if dst in t.fde:
                rec = helper(t, dst, resolve(objs, obj, s))
                if not (rec['relocation_qualified']):
                    raise AssertionError()
                if not (helpers.setdefault(hex(dst), rec) == rec):
                    raise AssertionError()
            else:
                raw = constant(objs, s.name)
                if not (t.read(dst, len(raw)) == raw):
                    raise AssertionError()
                constants[hex(dst)] = raw.hex()
        if k == 9:
            if not (d == -4 and GOT[dst] == t.rel[dst] and t.rel[dst] in t.fde):
                raise AssertionError()
            slots[hex(dst)] = hex(t.rel[dst])
            if s.name == 'timestamp_millis':
                if not (dst == 0x64e1268 and dest[x-6] == 0x464984):
                    raise AssertionError()
                raw = bytes.fromhex(constants['0x464984'])
                date(t, dest[x-6], raw)
                if not (body[x-9:x-6] == b'\x48\x8d\x3d' and body[x-2:x] == b'\xff\x15'):
                    raise AssertionError()
                # Unsigned quotient via high half of the product and shift.
                m = ((1 << 75) + 2999) // 3000
                if not (body[x+4:x+21] == b'\x48\xb9' + struct.pack('<Q', m) + bytes.fromhex('48f7e148c1ea0b')):
                    raise AssertionError()
                if not (struct.pack('<I', 3000) in body[x+21:x+38]):
                    raise AssertionError()
                defaults.append([hex(a+x-9), body[x-9:x+38].hex()])
                for wrong in (dest[x-6]+1, dest[x-6]-1):
                    if not (raw != t.read(wrong, 12)):
                        raise AssertionError()
    if not (len(descriptors) == (6 if a in (JSON, UPPER) else 7)):
        raise AssertionError()
    if not (len(defaults) == 2):
        raise AssertionError()
    if a in (JSON, UPPER):
        site, target, ty = {
            JSON: (0x1eec3d1, 0x1daeb80, 'serde_json::error::ErrorCode'),
            UPPER: (0x402fe84, 0x3f38b20, 'std::io::error::Error'),
        }[a]
        edge(t, a, site, target)
        if not (dest[site+1-a] == target):
            raise AssertionError()
        if not (helpers[hex(target)]['symbol'] == f'core::ptr::drop_in_place::<{ty}>'):
            raise AssertionError()
        if a == UPPER:
            if not (t.read(0x402fe6c, 4) == bytes.fromhex('4883f801')):
                raise AssertionError()
            if not (t.read(site-4, 4) == bytes.fromhex('498b7f08')):
                raise AssertionError()
    if not ({int(dst, 16) for dst, h in helpers.items()
            if not h.get('relocation_qualified')} == OPEN.get(a, set())):
        raise AssertionError()
    # Full-body and mask controls. A changed displacement requires a separate address check.
    for i in (0, n//2, n-1):
        if any(r['offset'] <= i < r['offset']+4 for r in rows):
            i = 4
        bad = bytearray(body)
        bad[i] ^= 1
        if not (not c.byte_progress.compare(f[1], bad, rows)['relocation_qualified']):
            raise AssertionError()
    for bad in (body[:-1], body+b'\0'):
        try:
            c.byte_progress.compare(f[1], bad, rows)
        except ValueError as exc:
            if not ('extent' in str(exc)):
                raise AssertionError()
        else:
            raise AssertionError('extent')
    field = next(r for r in rows if r['symbol'] == 'timestamp_millis')
    if not (not c.byte_progress.compare(f[1], body, [r for r in rows if r != field])['relocation_qualified']):
        raise AssertionError()
    x = field['offset']
    damaged = bytearray(body)
    damaged[x] ^= 1
    if not (c.byte_progress.compare(f[1], damaged, rows)['relocation_qualified']):
        raise AssertionError()
    if not (a+x+4+struct.unpack_from('<i', damaged, x)[0] != 0x64e1268):
        raise AssertionError()
    result.update(frame=unwind(t, obj, f, frames[a]), source_sha256=sha(f[1]),
                  target_sha256=sha(body), symbol=c.demangle([f[0]])[0], helpers=helpers,
                  got=slots, descriptors=descriptors, constants=constants, defaults=defaults, counts=dict(counts),
                  destinations={str(x): hex(v) for x, v in dest.items()})
    return result


def build(t, frames, root):
    objs = objects(root)
    pairs = readers(objs)
    upper = objects(root/'upper')
    extra = readers(upper)
    if not (pairs[RMP][1][1] == extra[RMP][1][1]):
        raise AssertionError()
    pairs[UPPER] = extra[JSON]
    records = {hex(a): compare(t, frames, upper if a == UPPER else objs, a, pairs.get(a, pairs[RMP]))
               for a in CALLS}
    ctrl = readers(objects(root/'required'))
    pool, windows, controls = bytearray(), [], {}
    for a, label in LABELS.items():
        f = pairs[a][1]
        r = records[hex(a)]
        g = ctrl[JSON if a == UPPER else a][1]
        if not (len(g[1]) != len(f[1]) and all(s.name != 'timestamp_millis' for _, _, s, _ in g[2])):
            raise AssertionError()
        controls[hex(a)] = dict(length=len(g[1]), sha256=sha(g[1]))
        windows.append(dict(start=a, end=t.fde[a], component='l1-shared', dependency=None,
                            offset=len(pool), symbol=label, body_sha256=sha(f[1]),
                            target_body_sha256=r['target_sha256'], raw_equal_bytes=r['raw_equal_bytes'],
                            relocations=c.rows_for(f)))
        pool.extend(f[1])
    return dict(target_sha256=c.SHA, windows=windows, windows_total=3, bytes_total=len(pool),
                raw_equal_bytes=sum(w['raw_equal_bytes'] for w in windows), comparisons=records,
                required=controls, unix_millis_sha256=clock(t, root)), bytes(pool)


def main():
    t = c.Target()
    imports(t)
    frames = {f['start']: f for f in fde_extents.eh_frame_records(t.raw)[1]}
    for dst, pairs in CALLS.items():
        for caller, site in pairs:
            edge(t, caller, site, dst)
    roots = [Path(s).resolve()/'hyper' for s in sys.argv[1:3]]
    if not (roots[0] != roots[1]):
        raise AssertionError()
    doc, pool = build(t, frames, roots[0])
    if not ((doc, pool) == build(t, frames, roots[1])):
        raise AssertionError()
    print('node115', c.SHA, 'clock', doc['unix_millis_sha256'])
    for a, r in doc['comparisons'].items():
        print(a, r['bytes'], 'raw', r['raw_equal_bytes'], 'outside fields', r['non_relocation_bytes'],
              'LSDA', len(r['frame']['lsda_hex'])//2, 'helpers', len(r['helpers']))
        for dst, h in r['helpers'].items():
            if not h.get('relocation_qualified'):
                print('open', dst, h['source_size'], h['target_size'])
    print('required', doc['required'])
    for name, data in [('bodies.bin', pool), ('census.json', (json.dumps(doc, indent=1, sort_keys=True)+'\n').encode())]:
        path = HERE/name
        if '--write' in sys.argv:
            path.write_bytes(data)
        if not (path.read_bytes() == data):
            raise AssertionError()
    c.HERE = HERE
    c.verify()


if __name__ == '__main__':
    main()
