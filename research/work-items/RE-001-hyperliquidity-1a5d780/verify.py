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
            assert a == JSON or 'rmp_serde' in name and 'any_inner' in name
            assert a not in out
            out[a] = (o, f)
    assert out.keys() == {RMP, JSON}
    return out


def constant(objs, symbol):
    [(o, s)] = [(o, s) for o in objs for s in o.st.get_symbol_by_name(symbol) or []
                if isinstance(s['st_shndx'], int)]
    i, p, n = s['st_shndx'], s['st_value'], s['st_size']
    assert n and i not in o.relocs
    return o.bytes(i)[p:p+n]


def date(t, addr, raw):
    assert len(raw) == 12 and raw == t.read(addr, 12)
    packed, seconds, nanos = struct.unpack('<III', raw)
    assert (packed >> 13, (packed >> 4) & 511, seconds, nanos) == (1971, 1, 0, 0)


def clock(t, root):
    [path] = (root/'calendar/release/deps').glob('node115_base-*.o')
    [base] = [f for f in c.Obj(path).funcs if 'unix_millis' in f[0]
              and c.demangle([f[0]])[0].split('::h')[0] == 'node115_base::time::unix_millis']
    [probe] = [f for f in c.Obj(root/'guard.o').funcs if f[0] == 'timestamp_millis']
    assert not base[2] and not probe[2] and t.fde[0x1567990] == 0x1567a38
    assert base[1] == probe[1] == t.read(0x1567990, 168)
    return sha(probe[1])


def descriptor(t, objs, obj, ref, dst):
    i, p, _ = ref
    raw = obj.bytes(i)
    assert p == 0 and len(raw) in (16, 24, 32)
    [(offset, (kind, sym, add))] = obj.relocs[i].items()
    have = t.read(dst, len(raw))
    target = t.rel[dst+offset]
    assert kind == 1 and add == 0
    if offset == 24:
        assert raw == have and target in t.fde
        name = c.demangle([sym.name])[0]
        assert 'Expected' in name
        method = dict(symbol=name, address=hex(target))
        if target != 0x5c4f180:
            fn = resolve(objs, obj, sym)
            method.update(helper(t, target, fn))
            assert method['relocation_qualified']
        return dict(vtable=raw.hex(), method=method)
    assert offset == 0
    size = int.from_bytes(raw[8:16], 'little')
    length = int.from_bytes(have[8:16], 'little')
    ref = obj.referent(sym, 0)
    if ref:
        index, off, _ = ref
        data = obj.bytes(index)[off:off+size]
    else:
        data = constant(objs, sym.name)
    value = t.read(target, length)
    assert len(data) == size
    if data.endswith(b'.rs'):
        suffix = data[data.rindex(b'/src/'):]
        assert value.endswith(suffix)
        loc = struct.unpack_from('<II', raw, 16)
        original = struct.unpack_from('<II', have, 16)
        assert loc == original or (suffix, loc, original) == (b'/src/read.rs', (597, 9), (570, 9))
        return dict(path_suffix=suffix.decode(), source_line_column=loc, target_line_column=original,
                    source_length=size, target_length=length, pointer=hex(target))
    assert raw == have and data == value
    assert value in (b'failed to fill whole buffer', b'struct Hyperliquidity with 2 elements')
    return dict(text=value.decode(), pointer=hex(target))


def compare(t, frames, objs, a, pair):
    obj, f = pair
    n, rows = len(f[1]), c.rows_for(f)
    assert frames[a]['end'] == t.fde[a] == a + n
    body = t.read(a, n)
    result = c.byte_progress.compare(f[1], body, rows)
    assert result['relocation_qualified']
    counts, bad, text = c.operand_check(t, obj, f, a)
    assert not bad and counts['jump-table'] == (0 if a in (JSON, UPPER) else 3)
    assert all(key in text for key in [b'spot_to_range', b'ensure_order_bucket_guard'])
    descriptors = {}
    dest, helpers, slots, constants, defaults = {}, {}, {}, {}, []
    for x, k, s, d in f[2]:
        dst = dest[x] = a+x+4+struct.unpack_from('<i', body, x)[0]
        assert k in (2, 4, 9)
        if k == 4:
            assert d == -4
            if dst == 0x63f0a50:
                assert s.name == '_Unwind_Resume'
            else:
                g = resolve(objs, obj, s)
                rec = helper(t, dst, g)
                assert helpers.setdefault(hex(dst), rec) == rec
        if k == 2 and (ref := obj.referent(s, d+4)):
            if ref[0] in obj.relocs and obj.sections[ref[0]].name.startswith('.data.rel.ro'):
                descriptors[hex(dst)] = descriptor(t, objs, obj, ref, dst)
        if k == 2 and not obj.referent(s, d+4):
            assert d == -4
            if dst in t.fde:
                rec = helper(t, dst, resolve(objs, obj, s))
                assert rec['relocation_qualified']
                assert helpers.setdefault(hex(dst), rec) == rec
            else:
                raw = constant(objs, s.name)
                assert t.read(dst, len(raw)) == raw
                constants[hex(dst)] = raw.hex()
        if k == 9:
            assert d == -4 and GOT[dst] == t.rel[dst] and t.rel[dst] in t.fde
            slots[hex(dst)] = hex(t.rel[dst])
            if s.name == 'timestamp_millis':
                assert dst == 0x64e1268 and dest[x-6] == 0x464984
                raw = bytes.fromhex(constants['0x464984'])
                date(t, dest[x-6], raw)
                assert body[x-9:x-6] == b'\x48\x8d\x3d' and body[x-2:x] == b'\xff\x15'
                # Unsigned quotient via high half of the product and shift.
                m = ((1 << 75) + 2999) // 3000
                assert body[x+4:x+21] == b'\x48\xb9' + struct.pack('<Q', m) + bytes.fromhex('48f7e148c1ea0b')
                assert struct.pack('<I', 3000) in body[x+21:x+38]
                defaults.append([hex(a+x-9), body[x-9:x+38].hex()])
                for wrong in (dest[x-6]+1, dest[x-6]-1):
                    assert raw != t.read(wrong, 12)
    assert len(descriptors) == (6 if a in (JSON, UPPER) else 7)
    assert len(defaults) == 2
    if a in (JSON, UPPER):
        site, target, ty = {
            JSON: (0x1eec3d1, 0x1daeb80, 'serde_json::error::ErrorCode'),
            UPPER: (0x402fe84, 0x3f38b20, 'std::io::error::Error'),
        }[a]
        edge(t, a, site, target)
        assert dest[site+1-a] == target
        assert helpers[hex(target)]['symbol'] == f'core::ptr::drop_in_place::<{ty}>'
        if a == UPPER:
            assert t.read(0x402fe6c, 4) == bytes.fromhex('4883f801')
            assert t.read(site-4, 4) == bytes.fromhex('498b7f08')
    assert {int(dst, 16) for dst, h in helpers.items()
            if not h.get('relocation_qualified')} == OPEN.get(a, set())
    # Full-body and mask controls. A changed displacement requires a separate address check.
    for i in (0, n//2, n-1):
        if any(r['offset'] <= i < r['offset']+4 for r in rows):
            i = 4
        bad = bytearray(body)
        bad[i] ^= 1
        assert not c.byte_progress.compare(f[1], bad, rows)['relocation_qualified']
    for bad in (body[:-1], body+b'\0'):
        try:
            c.byte_progress.compare(f[1], bad, rows)
        except ValueError as exc:
            assert 'extent' in str(exc)
        else:
            raise AssertionError('extent')
    field = next(r for r in rows if r['symbol'] == 'timestamp_millis')
    assert not c.byte_progress.compare(f[1], body, [r for r in rows if r != field])['relocation_qualified']
    x = field['offset']
    damaged = bytearray(body)
    damaged[x] ^= 1
    assert c.byte_progress.compare(f[1], damaged, rows)['relocation_qualified']
    assert a+x+4+struct.unpack_from('<i', damaged, x)[0] != 0x64e1268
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
    assert pairs[RMP][1][1] == extra[RMP][1][1]
    pairs[UPPER] = extra[JSON]
    records = {hex(a): compare(t, frames, upper if a == UPPER else objs, a, pairs.get(a, pairs[RMP]))
               for a in CALLS}
    ctrl = readers(objects(root/'required'))
    pool, windows, controls = bytearray(), [], {}
    for a, label in LABELS.items():
        f = pairs[a][1]
        r = records[hex(a)]
        g = ctrl[JSON if a == UPPER else a][1]
        assert len(g[1]) != len(f[1]) and all(s.name != 'timestamp_millis' for _, _, s, _ in g[2])
        controls[hex(a)] = dict(length=len(g[1]), sha256=sha(g[1]))
        windows.append(dict(start=a, end=t.fde[a], component='l1-shared', dependency=None,
                            offset=len(pool), symbol=label, body_sha256=sha(f[1]),
                            target_body_sha256=r['target_sha256'], raw_equal_bytes=r['raw_equal_bytes'],
                            relocations=c.rows_for(f)))
        pool.extend(f[1])
    return dict(target_sha256=c.SHA, windows=windows, windows_total=3, bytes_total=len(pool),
                raw_equal_bytes=sum(w['raw_equal_bytes'] for w in windows), comparisons=records,
                required=controls, unix_millis_sha256=clock(t, root)), bytes(pool)


EXPECTED_OFFLINE_LOG_EXACT = ['node115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 clock 3b50c6584eabfbfcf5c1329c126ef90709008448ffb170463d06412040b0b02f', '0x402f2f0 5401 raw 5045 outside fields 5033 LSDA 212 helpers 17', 'open 0x3ef1a90 207 102', 'open 0x3c86df0 2522 1803', '0x1a5d780 6325 raw 5933 outside fields 5925 LSDA 204 helpers 21', '0x1eeb790 5369 raw 5027 outside fields 5005 LSDA 212 helpers 17', 'open 0x1d75420 207 102', 'open 0x2d88950 2522 1809', '0x3090750 6325 raw 5939 outside fields 5925 LSDA 204 helpers 21', 'open 0x30273d0 56 56', 'open 0x3003e70 383 383', '0x4a22f10 6325 raw 5942 outside fields 5925 LSDA 204 helpers 21', "required {'0x1a5d780': {'length': 6621, 'sha256': '6afebca2f7818c5fa68d4c490e4ed12e82225fc5601fca6d49cc2ddbb3e56707'}, '0x1eeb790': {'length': 5445, 'sha256': 'a9a9f7553e01110d4b3854b08d7d69eac5d0bc1f5a06fd18ae63872155965951'}, '0x402f2f0': {'length': 5445, 'sha256': 'a9a9f7553e01110d4b3854b08d7d69eac5d0bc1f5a06fd18ae63872155965951'}}"]

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    t = c.Target()
    imports(t)
    frames = {f['start']: f for f in fde_extents.eh_frame_records(t.raw)[1]}
    for dst, pairs in CALLS.items():
        for caller, site in pairs:
            edge(t, caller, site, dst)
    roots = [Path(s).resolve()/'hyper' for s in sys.argv[1:3]]
    assert roots[0] != roots[1]
    doc, pool = build(t, frames, roots[0])
    assert (doc, pool) == build(t, frames, roots[1])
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
        assert path.read_bytes() == data
    c.HERE = HERE
    c.verify()


if __name__ == '__main__':
    main()
