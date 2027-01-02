"""RE-001 #3914. Compare the AgentTracker dispatcher and its copied-byte arm."""
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-untriggered-map-27ffea0'))
from compare import c, edge, fde_extents, imports, sha, unwind

V, P, T = 0x180fd00, 0x1a59020, 0x47e7620
LABELS = {V: 'AgentTracker MessagePack copied-byte sequence visitor with wrapped extra agents',
          P: 'AgentTracker MessagePack any_inner with wrapped extra agents'}
FIELDS = 'user_to_main_agent user_to_extra_agents agent_to_user address_to_nonce_set user_to_pending_agent_removals'.split()


def objects(path):
    return [c.Obj(p) for p in sorted(path.glob('seq_bin.libseq.*.rcgu.o.rcgu.o'))]


def select(objs, word):
    [pair] = [(o, f) for o in objs for f in o.funcs if word in f[0]
              and 'AgentTracker' in f[0] and len(f[1]) > 2000]
    return pair


def relocs(f):
    rows = c.rows_for(f)
    for r in rows:
        if r['type'] == 22:
            r['relaxation'] = 'gottpoff-ie-le'
    return rows


def resolve(objs, owner, sym):
    if sym['st_shndx'] == 'SHN_UNDEF':
        [g] = [g for o in objs for g in o.funcs if g[0] == sym.name]
    else:
        [g] = [g for g in owner.funcs if (g[3], g[4]) == (sym['st_shndx'], sym['st_value'])]
    return g


def helper(t, addr, g):
    n = t.fde[addr] - addr
    body = t.read(addr, n)
    result = dict(symbol=c.demangle([g[0]])[0], source_size=len(g[1]), target_size=n,
                  source_sha256=sha(g[1]), target_sha256=sha(body))
    if len(g[1]) == n:
        q = c.byte_progress.compare(g[1], body, relocs(g))
        result.update({k: q[k] for k in ('raw_equal_bytes', 'non_relocation_bytes',
                                         'non_relocation_difference_offsets', 'relocation_qualified')})
    return result


def data(t, a, obj, f, dest):
    # Verify the complete &str, Expected vtable, empty hash table and TLS accessor.
    for x, size, slot in [(54, 16, 0), (61, 32, 24), (527, 32, 0), (1608, 8, 0)]:
        [(sym, add)] = [(s, d) for off, k, s, d in f[2] if off == x and k == 2]
        i, off, _ = obj.referent(sym, add + 4)
        b = obj.bytes(i)[off:off+size]
        if not (b == t.read(dest[x], size)):
            raise AssertionError()
        k, s, d = obj.relocs[i][off+slot]
        if not (k == 1):
            raise AssertionError()
        dst = t.rel[dest[x]+slot]
        if x in (54, 527):
            content = b'struct AgentTracker with 5 elements' if x == 54 else b'\xff'*16
            if not (t.read(dst, len(content)) == content == obj.bytes(s['st_shndx'])[d:d+len(content)]):
                raise AssertionError()
        elif x == 61:
            if not ('Expected>::fmt' in c.demangle([s.name])[0] and dst == 0x5c4f180):
                raise AssertionError()
        else:
            if not (dst == (0x1879450 if a == V else 0x484e0a0)):
                raise AssertionError()
        if not (dest[553] == dest[527] + 16):
            raise AssertionError()
    for x, file, line, col in [(2663, b'serde_core/src/de/value.rs', 1096, 17),
                               (2694, b'hashbrown-0.15.2/src/raw/mod.rs', 2489, 9),
                               (2703, b'hashbrown-0.15.2/src/raw/mod.rs', 169, 43)]:
        n, l, k = struct.unpack('<QII', t.read(dest[x]+8, 16))
        if not ((l, k) == (line, col) and t.read(t.rel[dest[x]], n).endswith(file)):
            raise AssertionError()


def compare(t, frames, objs, a, pair):
    obj, f = pair
    b = f[1]
    n = len(b)
    if not (frames[a]['end'] == t.fde[a] == a+n):
        raise AssertionError()
    body = t.read(a, n)
    rows = relocs(f)
    result = c.byte_progress.compare(b, body, rows)
    if not (result['relocation_qualified']):
        raise AssertionError()
    counts, bad, text = c.operand_check(t, obj, f, a)
    if not (not bad):
        raise AssertionError()
    if a == P:
        if not (counts['jump-table'] == 5 and all(x.encode() in text for x in FIELDS)):
            raise AssertionError()
    dest, helpers, got = {}, {}, {}
    for x, k, s, d in f[2]:
        disp = struct.unpack_from('<i', body, x)[0]
        if k == 22:
            if not (a != P and x in (480, 1167) and disp == -1104 and d == -4):
                raise AssertionError()
            if not ('RandomState>::new::KEYS' in c.demangle([s.name])[0]):
                raise AssertionError()
            damaged = bytearray(body)
            damaged[x-1] ^= 1
            try:
                c.byte_progress.compare(b, damaged, rows)
            except ValueError as exc:
                if not ('Relaxation bytes' in str(exc)):
                    raise AssertionError()
            else:
                raise AssertionError('TLS register corruption accepted')
            dest[x] = disp
            continue
        addr = dest[x] = a+x+4+disp
        if not (k in (2, 4, 9)):
            raise AssertionError()
        if k == 4:
            if not (d == -4):
                raise AssertionError()
            if addr == 0x63f0a50:
                if not (s.name == '_Unwind_Resume'):
                    raise AssertionError()
            else:
                g = resolve(objs, obj, s)
                if addr == V:
                    if not (g == select(objs, 'visit_seq')[1] and x == 0x1a5a22d - P):
                        raise AssertionError()
                rec = helper(t, addr, g)
                if not (helpers.setdefault(hex(addr), rec) == rec):
                    raise AssertionError()
        if k == 9:
            if not (d == -4):
                raise AssertionError()
            if addr == 0x64df508:
                if not (s.name == 'memcpy'):
                    raise AssertionError()
            else:
                if not (t.rel[addr] in t.fde):
                    raise AssertionError()
                got[hex(addr)] = hex(t.rel[addr])
    if a != P:
        data(t, a, obj, f, dest)
        if not (len(helpers) == 14 and all(h.get('relocation_qualified') for h in helpers.values())):
            raise AssertionError()
    for i in (0, 4, n-5):
        damaged = bytearray(b)
        damaged[i] ^= 1
        if not (not c.byte_progress.compare(damaged, body, rows)['relocation_qualified']):
            raise AssertionError()
    if not (a+1 not in t.fde):
        raise AssertionError()
    for invalid in (b[:-1], b+b'\0'):
        try:
            c.byte_progress.compare(invalid, body, rows)
        except ValueError as exc:
            if not ('extent' in str(exc)):
                raise AssertionError()
        else:
            raise AssertionError('unequal lengths accepted')
    # Delete an actual call relocation and independently corrupt the target edge.
    call = next(r for r in rows if r['type'] == 4)
    if not (not c.byte_progress.compare(b, body, [r for r in rows if r != call])['relocation_qualified']):
        raise AssertionError()
    at = call['offset']
    damaged = bytearray(body)
    damaged[at] ^= 1
    if not (c.byte_progress.compare(b, damaged, rows)['relocation_qualified']):
        raise AssertionError()
    if not (a+at+4+struct.unpack_from('<i', damaged, at)[0] != dest[at]):
        raise AssertionError()
    if a == P:
        if not (len(helpers) == 33):
            raise AssertionError()
        if not ({v for v, h in helpers.items() if not h.get('relocation_qualified')} == {
            '0x1891110', '0x18a1ab0', '0x188bfc0'}):
            raise AssertionError()
        if not (t.read(0x1a5972b, 5) == bytes.fromhex('ba01000000')):
            raise AssertionError()
        edge(t, P, 0x1a59730, 0x19ccaf0)
    else:
        if not ({r['offset'] for r in rows if r['type'] == 22} == {480, 1167}):
            raise AssertionError()
    eh = unwind(t, obj, f, frames[a])
    result.update(frame=eh, source_sha256=sha(b), target_sha256=sha(body), helpers=helpers,
                  got=got, destinations={str(x):hex(v) for x,v in dest.items()},
                  symbol=c.demangle([f[0]])[0], counts=dict(counts))
    return result


def build(t, frames, root):
    objs = objects(root/'full')
    pairs = {V: select(objs, 'visit_seq'), P: select(objs, 'any_inner')}
    pairs[T] = pairs[V]
    records = {hex(a): compare(t, frames, objs, a, pair) for a, pair in pairs.items()}
    pool, windows = bytearray(), []
    for a in (V, P):
        f = pairs[a][1]
        rec = records[hex(a)]
        windows.append(dict(start=a, end=t.fde[a], component='l1-shared', dependency=None,
                            offset=len(pool), symbol=LABELS[a], body_sha256=sha(f[1]),
                            target_body_sha256=rec['target_sha256'], raw_equal_bytes=rec['raw_equal_bytes'],
                            relocations=relocs(f)))
        pool.extend(f[1])
    control = {}
    for variant, word, n in [('direct', 'visit_seq', 3055), ('wrap', 'any_inner', 14100)]:
        _, f = select(objects(root/variant), word)
        if not (len(f[1]) == n):
            raise AssertionError()
        control[variant] = dict(bytes=n, sha256=sha(f[1]))
        if variant == 'direct':
            if not (c.byte_progress.compare(f[1], t.read(0x2f94e10, n), relocs(f))['relocation_qualified']):
                raise AssertionError()
    return dict(target_sha256=c.SHA, windows=windows, windows_total=2, bytes_total=len(pool),
                raw_equal_bytes=sum(w["raw_equal_bytes"] for w in windows),
                comparisons=records, controls=control), bytes(pool)


def main():
    if not (Path(sys.argv[1]).resolve() != Path(sys.argv[2]).resolve()):
        raise AssertionError()
    t = c.Target()
    imports(t)
    frames = {f['start']:f for f in fde_extents.eh_frame_records(t.raw)[1]}
    for caller, site, dst in [(0x1850600, 0x1851b1a, P), (0x199ce60, 0x199d4b6, P),
                              (P, 0x1a5a22c, V), (0x4a92560, 0x4a9374b, T)]:
        edge(t, caller, site, dst)
        if not (site+1+5+int.from_bytes(t.read(site+2, 4),'little',signed=True) != dst):
            raise AssertionError()
    doc, pool = build(t, frames, Path(sys.argv[1]))
    if not ((doc, pool) == build(t, frames, Path(sys.argv[2]))):
        raise AssertionError()
    print('node115', c.SHA)
    for a, r in doc['comparisons'].items():
        print(a, r['bytes'], 'raw', r['raw_equal_bytes'], 'outside fields', r['non_relocation_bytes'],
              'LSDA', len(r['frame']['lsda_hex'])//2, 'helpers', len(r['helpers']))
        for dst, h in r['helpers'].items():
            if not h.get('relocation_qualified'):
                print('open', dst, h['source_size'], h['target_size'])
    for name, data_bytes in [('bodies.bin', pool), ('census.json', (json.dumps(doc, indent=1, sort_keys=True)+'\n').encode())]:
        path = HERE/name
        if '--write' in sys.argv:
            path.write_bytes(data_bytes)
        if not (path.read_bytes() == data_bytes):
            raise AssertionError()
    c.HERE = HERE
    c.verify()


if __name__ == '__main__':
    main()
