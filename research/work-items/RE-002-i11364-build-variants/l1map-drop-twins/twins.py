"""Address-first retry of the 48 negative drop bindings."""
import json
import struct
import sys
from collections import defaultdict
from pathlib import Path

P = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(P/'l1map-cleanup-dispatch'))
from dispatch import u, OUT, digest, pc


def header(t, starts):
    sec = t.secs['.eh_frame_hdr']
    base = sec['address']
    data = t.data[sec['offset']:sec['offset']+sec['size']]
    assert data[:4] == bytes.fromhex('011b033b')
    delta, count = struct.unpack_from('<iI', data, 4)
    assert base+4+delta == t.secs['.eh_frame']['address']
    assert count == len(t.fdes) and len(data) == 12+8*count
    print('header', hex(base), data[:12].hex(), count)
    for rank, a in enumerate(sorted(t.fdes)):
        if a in starts:
            pos = 12+8*rank
            row = data[pos:pos+8]
            x, y = struct.unpack('<ii', row)
            assert (base+x, base+y) == (a, t.frame(a)['fde'])
            print('lookup', rank, hex(base+pos), row.hex(), hex(a), hex(base+y))


def check(t, a, definition):
    path, o, names, sec, x, n = definition
    h = o.frame(sec, x)
    f = t.frame(a)
    assert not u.differences(h, f) and h['range'] == n
    assert h['filters'] == {1: (-1,)} and h['types'] == ()
    i, pos, end, (cie, _), _ = o._sites[sec, x]
    j, offset = o.place(o.relocations(i)[pos+17])
    raw = o.section(j)[offset:offset+len(h['lsda'])]
    assert raw == h['lsda'] and raw[-1] == 0
    assert 'lsda' in u.differences(dict(h, lsda=raw[:-1]+b'\1'), f)
    b, fields = o.body(sec, x, n)
    code = t.body(a, n)
    assert b != code and u.same_code(b, fields, code)
    assert not u.same_code(b, fields, bytes([code[0]^1])+code[1:])
    assert not u.same_code(b, fields, code[:-1])
    print('object', path, sec, x, n, *names)
    print('raw', b.hex(), cie.hex(), o.section(i)[pos:end].hex(), raw.hex())
    edges = {}
    for r, width in fields:
        k, sym, add = o.relocations(sec)[x+r]
        assert width == 4 and add == -4
        name = o.symbol(sym)
        ptr = pc(code, a, r)
        if k == 4:
            assert code[r-1] == (0xe9 if r == 81 else 0xe8)
            dest = ptr
            if name == '_Unwind_Resume':
                assert dest == 0x63f0a50
            else:
                assert dest in t.fdes
        else:
            assert k == 9 and code[r-2:r] == bytes.fromhex('ff25' if r == 113 else 'ff15')
            dest = int(t.slots[ptr], 16)
            assert (name, dest) in {('_rjem_sdallocx', 0x635de30),
                                    ('_RNvNtCsgEmfK2I1SDS_4core9panicking16panic_in_cleanup', 0x1680cab)}
        print('edge', r, k, name, hex(ptr), hex(dest))
        edges[r] = dest
    # A displacement change survives the object mask but changes the resume edge.
    r = 144 if n == 154 else 260
    changed = code[:r]+bytes([code[r]^1])+code[r+1:]
    assert u.same_code(b, fields, changed)
    assert pc(changed, a, r) != edges[r] == 0x63f0a50
    return edges


def main():
    t = u.load_target()
    print(u.SHA256)
    log = (P/'l1map-drop-frames/drop.log').read_bytes()
    assert digest(log) == '822e4dc211c64fb3fd885292fc966dcba689e0b0e27dabfcdade46184f1144a6'
    groups = {}
    for block in log.decode().split('destination ')[1:]:
        lines = block.splitlines()
        candidates = [l.split() for l in lines if l.startswith('object ')]
        if candidates and all(c[7] == '0' for c in candidates):
            groups[int(lines[0].split()[0], 16)] = lines
    assert len(groups) == 48
    twin, other = 0x2782480, 0x5b242d0
    header(t, set(groups) | {twin})
    sizes = defaultdict(list)
    for a in sorted(set(groups) | {twin}):
        sizes[t.frame(a)['range']].append(a)
    found = defaultdict(list)
    counts = defaultdict(int)
    paths = sorted(OUT.glob('*.alt_state_decode*-*.rcgu.o.rcgu.o'))
    assert len(paths) == 191
    for path in paths:
        o = u.Object(path.read_bytes())
        for names, s, x, n in o.functions():
            if n not in sizes:
                continue
            counts[n] += 1
            b, fields = o.body(s, x, n)
            for a in sizes[n]:
                if u.same_code(b, fields, t.body(a, n)):
                    found[a].append((path.name, o, names, s, x, n))
    assert set(found) == {twin, other, 0x277a9b0}
    registry = json.loads(Path('research/byte-windows/dep-rust-core-02.json').read_bytes())
    by_va = {}
    for a in sorted(set(groups) | {twin}):
        f = t.frame(a)
        n = f['range']
        code = t.body(a, n)
        print('scan', hex(a), n, digest(code), counts[n], len(found[a]))
        if not found[a]:
            continue
        if a in groups:
            print('original', groups[a][0])
            for line in groups[a]:
                if line.startswith('call '):
                    _, parent, site, raw, *_ = line.split()
                    va = int(site, 16)
                    ins = t.body(va, 5)
                    assert ins.hex() == raw and ins[0] == 0xe8 and pc(ins, va, 1) == a
                    print(line)
        at = t._offset('.gcc_except_table', f['lsda_va'])
        assert t.data[at:at+len(f['lsda'])] == f['lsda']
        print('target', code.hex(), hex(f['cie_va']), t._record_bytes(f['cie_va']).hex(),
              hex(f['fde']), t._record_bytes(f['fde']).hex(), hex(f['lsda_va']),
              f['lsda'].hex(), f['sites'], f['filters'])
        for definition in found[a]:
            edges = check(t, a, definition)
            assert by_va.setdefault(a, edges) == edges
            if a in (twin, other):
                row, = [w for w in registry['windows'] if w['start'] == a]
                assert row['end'] == a+n and digest(code) == row['target_body_sha256']
                src = row['source']
                start = src['offset']
                _, o, _, s, x, _ = definition
                b, _ = o.body(s, x, n)
                assert b == Path(src['path']).read_bytes()[start:start+src['length']]
                assert digest(b) == src['body_sha256']
                print('registered', row['id'], digest(b))
    assert by_va[twin].keys() == by_va[other].keys()
    delta = [r for r in by_va[twin] if by_va[twin][r] != by_va[other][r]]
    assert delta == [69, 215, 252]
    print('different destinations', delta)


if __name__ == '__main__':
    if not __debug__:
        raise RuntimeError('enable assertions')
    main()
