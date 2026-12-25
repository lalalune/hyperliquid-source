"""Bind three recursive checkpoint clones to map destruction and its iterator."""
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'vector-unwind'))
from compare import body, build, call, capture, check_free, compare, extract, read, resolve
from fde_extents import eh_frame_records

# Caller, clone site, subtree, partial map cleanup, iterator, node.rs base,
# edge assertion, map location. The second cleanup differs from the outer set.
ROWS = [
    (0x25d3f20, 0x25d4004, 0x245ff70, 0x2472d50, 0x24495b0, 0x641fab8, 0x5cd71b, 0x64304a8),
    (0x59ffa30, 0x59ffb14, 0x5223620, 0x51b6100, 0x51ded00, 0x649a4b0, 0x9133ab, 0x64a3ea0),
    (0x4468e30, 0x4468fa4, 0x391def0, 0x392f780, 0x3909c40, 0x6465080, 0x797d67, 0x646f260),
]
GOT = {
    '_rjem_malloc': (0x64df480, 0x6355830),
    'memcpy': (0x64df508, None),
    '9panicking5panic': (0x64df730, 0x1680e60),
    '18handle_alloc_error': (0x64df490, 0x141e251),
    '13unwrap_failed': (0x64df830, 0x1680c10),
    '12handle_error': (0x64df498, 0x141e264),
    '_rjem_sdallocx': (0x64df4a0, 0x635de30),
    '16panic_in_cleanup': (0x64df4c0, 0x1680cab),
}


def frames(img, starts):
    result = {}
    for rec in eh_frame_records(img.blob, img.sections)[1]:
        start = rec['start']
        if start not in starts:
            continue
        p = rec['fde']
        raw = read(img, p, int.from_bytes(read(img, p, 4), 'little')+4)
        ls = rec['lsda']
        table = read(img, ls, 92) if ls else b''
        if ls:
            assert table[:5].hex() == 'ff9b550151' and table[86:] == b'\x7f'+bytes(5)
        result[start] = raw[12:17], raw[17+raw[16]:], table
        print('frame', hex(start), hex(p), raw.hex(), hex(ls or 0), table.hex() or 'absent')
    assert set(result) == starts
    return result


def payload(img, p):
    return read(img, img.relative()[p], int.from_bytes(read(img, p+8, 8), 'little')), read(img, p+8, 16)


def main(out):
    node = capture()
    a, b = (build(out / name) for name in ('a', 'b'))
    for key in ('clone_subtree', 'Drop$GT$4drop', '10dying_next', 'ptr90drop_in_place'):
        assert extract(a, key) == extract(b, key)
    r, fields, v = extract(a, 'clone_subtree')
    dr, de, dv = extract(a, 'Drop$GT$4drop')
    _, _, step = extract(a, '10dying_next')
    assert len(fields) == 34 and len(r) == 1205 and len(dr) == 196
    assert list(de) == [98, 122, 135]
    free = check_free(a[0], dr, dv, 122, de[122])
    for p in (98, 135):
        assert resolve(dr, dv, p) == step and '10dying_next' in de[p][2]
    local = frames(a[0], {v, dv})
    native = frames(node, {x for row in ROWS for x in row[2:4]})
    imports = subprocess.check_output(['readelf', '-Wr', 'artifacts/node/115/hl-node'], text=True)
    for slot, name in [(0x64df508, 'memcpy@GLIBC_2.14'), (0x64ee178, '_Unwind_Resume@GCC_3.0')]:
        [row] = [s for s in imports.splitlines() if s.startswith(f'{slot:016x} ') and name in s]
        print(row)
    plt = read(node, 0x63f0a50, 6)
    assert plt[:2] == b'\xff\x25' and resolve(plt, 0x63f0a50, 2) == 0x64ee178
    for scan, site, clone, drop, it, base, edge, loc in ROWS:
        assert node.fde(site) == node.exact_fde(scan)
        call(node, site, clone)
        span, cfi, lsda = native[clone]
        assert local[v] == (span, cfi + bytes(4), lsda)
        assert native[drop] == local[dv]
        compare(node, drop, dr, {98: it, 122: free, 135: it})
        data = {865: base+24, 872: edge, 886: 0x4585c0, 893: base+48,
                911: 0x4585c0, 918: base, 956: loc, 989: base+72}
        dest = {}
        for p, (kind, addr, sym, sign, add) in fields.items():
            src = resolve(r, v, p)
            if kind == 'R_X86_64_GOTPCREL':
                [key] = [k for k in GOT if sym.endswith(k)]
                dest[p], target = GOT[key]
                if target:
                    assert node.relative()[dest[p]] == target
                    assert a[0].relative()[src] == int(addr, 16)
                print('slot', p, key, hex(dest[p]), hex(target or 0))
            elif kind == 'R_X86_64_PLT32':
                if p == 1195:
                    assert sym == '_Unwind_Resume'
                    dest[p] = 0x63f0a50
                else:
                    assert src == int(addr, 16) == (v if p in (53, 312) else dv)
                    dest[p] = clone if src == v else drop
                call(node, clone+p-1, dest[p])
            else:
                assert kind == 'R_X86_64_PC32'
                dest[p] = q = data[p]
                assert src == int(addr, 16) + int(sign+add, 16) + 4
                if p in (872, 886, 911):
                    size = 48 if p == 872 else 32
                    assert read(node, q, size) == read(a[0], src, size)
                    print('literal', hex(q), read(node, q, size))
                else:
                    assert payload(node, q) == payload(a[0], src)
                    print('location', hex(q), payload(node, q))
        compare(node, clone, r, dest)
        if drop == 0x51b6100:
            for p in (1148, 1187):
                assert resolve(body(node, clone), clone, p) != 0x524ebc0
            print('outer set substitution rejected twice')


if __name__ == '__main__':
    main(Path(sys.argv[1]))
