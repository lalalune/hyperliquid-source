"""Bind directory set destruction to the iterator used by each checkpoint scan."""
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'vector-unwind'))
from compare import body, build, call, capture, check_free, compare, digest, extract, read, resolve
from fde_extents import eh_frame_records

# Scanner, landing call, destructor, dying_next, two Locations, direct scanner uses.
SCANS = [
    (0x25d3f20, 0x25d4c7b, 0x2472d50, 0x24495b0, 0x642fba8, 0x642fc20,
     (0x25d48dd, 0x25d492a, 0x25d4a00, 0x25d4a49)),
    (0x59ffa30, 0x5a0078b, 0x524ebc0, 0x51ded00, 0x64a36e8, 0x64a37a8,
     (0x5a003ed, 0x5a0043a, 0x5a00510, 0x5a00559)),
    (0x4468e30, 0x4469990, 0x392f780, 0x3909c40, 0x646ebc0, 0x646ec38,
     (0x44697cd, 0x4469819, 0x4469847, 0x4469899)),
]


def prior_body():
    packet = Path('research/work-items/RE-002-node115-wave20-sysroot-mono-census')
    records = json.loads((packet / 'windows.json').read_text(encoding="utf-8"))['records']
    data = (packet / 'bodies.bin').read_bytes()[71140:71140+938]
    sha = 'bcbaa628b4ddf6773815fb242505f9d969994cc618d6bfc6ad7afc3e322e10b7'
    assert digest(data) == sha
    for row in SCANS:
        [rec] = [r for r in records if r['start'] == row[3]]
        assert rec['source_offset'] == 71140 and rec['source_body_sha256'] == sha
        assert '10dying_next' in rec['symbol']
        assert [(r['offset'], r['kind'], r['width'], r['addend']) for r in rec['relocations']] == [
            (p, 2 if p in (911, 926) else 9, 4, -4)
            for p in (229, 298, 499, 904, 911, 917, 926, 932)]
    print('Wave20 cg2', sha)
    return data


def unwind(image, wanted):
    out = {}
    for rec in eh_frame_records(image.blob, image.sections)[1]:
        start = rec['start']
        if start not in wanted:
            continue
        addr = rec['fde']
        size = int.from_bytes(read(image, addr, 4), 'little') + 4
        raw = read(image, addr, size)
        lsda = rec['lsda']
        table = read(image, lsda, 20) if lsda else b''
        if lsda:
            assert table[:4] == bytes.fromhex('ffff0110')
        print('fde', hex(start), hex(addr), raw.hex(), 'lsda', hex(lsda or 0), table.hex() or 'absent')
        out[start] = raw[17+raw[16]:], table
    return out


def location(image, ptr):
    path = image.relative()[ptr]
    size = int.from_bytes(read(image, ptr+8, 8), 'little')
    return read(image, path, size), read(image, ptr+8, 16)


def main(out):
    node = capture()
    assert node.relative()[0x64df830] == 0x1680c10
    control, a, b = [build(out / name) for name in ('default', 'a', 'b')]
    drop, it = 'ptr90drop_in_place', '10dying_next'
    for key in (drop, it):
        assert extract(a, key) == extract(b, key)
        assert len(extract(control, key)[0]) != len(extract(a, key)[0])
    raw, fields, va = extract(a, drop)
    fresh, edges, iterator = extract(a, it)
    assert len(raw) == 196 and len(fresh) == 938
    assert list(fields) == [98, 122, 135]
    free = check_free(a[0], raw, va, 122, fields[122])
    for off in (98, 135):
        kind, dest, sym, sign, add = fields[off]
        assert (kind, sign, add) == ('R_X86_64_PLT32', '-', '4')
        assert it in sym and resolve(raw, va, off) == int(dest, 16) == iterator
    print('fresh iterator', fresh.hex())
    prior = prior_body()
    local = unwind(a[0], {va, iterator})
    target = unwind(node, {v for row in SCANS for v in row[2:4]})
    for scan, landing, destructor, step, first, second, calls in SCANS:
        assert read(node, landing-8, 8) == bytes.fromhex('488dbc24a8000000')
        assert node.fde(landing) == node.exact_fde(scan)
        call(node, landing, destructor)
        for site in calls:
            assert node.fde(site) == node.exact_fde(scan)
            call(node, site, step)
        for site in (destructor+97, destructor+134):
            call(node, site, step)
        compare(node, destructor, raw, {98: step, 122: free, 135: step})
        assert target[destructor] == local[va] and not target[destructor][1]
        assert target[step][1] == local[iterator][1] != b''
        print('step CFI equal', target[step][0] == local[iterator][0])
        actual = body(node, step)
        assert len(actual) == len(fresh)
        differences = [i for i, (x,y) in enumerate(zip(fresh, actual))
                       if x != y and all(not p <= i < p+4 for p in edges)]
        print('fresh step raw', sum(x == y for x,y in zip(fresh, actual)),
              'nonfield differences', len(differences), 'first', differences[:8])
        assert differences
        for off, dest, line, col in ((911, first, 600, 48), (926, second, 198, 39)):
            src = resolve(fresh, iterator, off)
            assert edges[off][0] == 'R_X86_64_PC32' and int(edges[off][1],16) == src
            assert node.relative()[dest] == 0x43a956
            assert location(a[0], src) == location(node, dest)
            assert node.location(dest, node.relative()) == (
                'library/alloc/src/collections/btree/navigate.rs', line, col)
            print('location', hex(dest), read(node, dest, 24).hex(), location(node, dest)[0], line, col)
            assert location(node, dest) != location(node, second if dest == first else first)
            assert edges[off+6][2].endswith('13unwrap_failed')
            assert a[0].relative()[resolve(fresh, iterator, off+6)] == int(edges[off+6][1],16)
        placed = {p: free for p in (229, 298, 499, 904)}
        placed.update({911: first, 917: 0x64df830, 926: second, 932: 0x64df830})
        compare(node, step, prior, placed)


if __name__ == '__main__':
    main(Path(sys.argv[1]))
