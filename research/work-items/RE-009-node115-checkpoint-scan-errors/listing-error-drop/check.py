"""RE-009 checkpoint listing failure to the concrete anyhow destructor."""
import json
import sys
from pathlib import Path

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent / 'diagnostic-construct'))
from check import Object, SHA256, compare, dest, load_image, require, sha
from verify import import_name, relative


def objects(folder):
    for f in sorted(Path(folder).glob('listing.listing*rcgu.o')):
        data = f.read_bytes()
        if data.startswith(b'\x7fELF'):
            yield Object(data)


def extract(folder):
    (o, s), = [(o, s) for o in objects(folder) for s in o.functions
               if '11object_drop17' in s]
    name, b, refs = o.functions[s]
    edges = [(n, k, a, r[0].split('17h')[0]) for n, k, a, r in o.edges(s)]
    require(refs == [e[:3] for e in edges], 'FUNC vs RELA')
    return name.split('17h')[0], b, edges


def main():
    im = load_image()
    rel = im.relative()
    print('RE-009 Linux x86-64 #115', SHA256, sys.version.split()[0])

    def body(va):
        p = im.offset(va)
        b = im.blob[p:p+im.exact_fde(va)[1]-va]
        print('FDE', hex(va), len(b), sha(b))
        return b

    def span(b, off, value):
        print(hex(off), value)
        require(b[off:off+len(value)//2] == bytes.fromhex(value), 'flow')

    scan = body(0x4468e30)
    span(scan, 0x7e, 'ff15b47a0702488b742428837c2420010f85aa0000004989742408eb63')
    span(scan, 0xfe, '48b8000000000000008049890424')
    wrapper = body(0x1501290)
    span(wrapper, 21, 'ff15c5f6fd040fb6442408488b3c243c020f848f000000')
    span(wrapper, 173, '31c04889034889d84883c4705bc3e830b6fcff48894308b801000000ebe4')
    require(rel[dest(scan, 0x4468e30, 128)] == 0x1501290 and
            rel[dest(wrapper, 0x1501290, 23)] == 0x5c9ca30 and
            dest(wrapper, 0x1501290, 188) == 0x14cc980, 'wrapper')
    span(body(0x14cc980), 62, 'e8adf6ffff')
    ctor = body(0x14cc070)
    span(ctor, 5, '488d052ce3f20448890424')
    span(ctor, 42, '48897c2438bf40000000')
    root = dest(ctor, 0x14cc070, 8)
    va = rel[root]
    require(root == 0x63fa3a8 and va == 0x14cb850, 'object_drop')
    x = body(va)
    print('target', hex(va), x.hex())
    name, b, edges = extract(sys.argv[1])
    require((name, b, edges) == extract(sys.argv[2]), 'build drift')
    print(name, b.hex(), edges)
    roles = [('LazyLock', 0x1553950), ('std..io..error..Error', 0x14c4d00),
             ('_rjem_sdallocx', 0x64df4a0), ('std..io..error..Error', 0x14c4d00),
             ('panic_in_cleanup', 0x64df4c0), ('_rjem_sdallocx', 0x64df4a0),
             ('_Unwind_Resume', 0x63f0a50)]
    require(rel[0x64df4a0] == 0x635de30 and rel[0x64df4c0] == 0x1680cab and
            import_name(im, relative(im, 0x63f0a50, b'\xff\x25'), True)
            == '_Unwind_Resume', 'GOT/PLT')
    masks = []
    for (n, k, a, symbol), (role, target) in zip(edges, roles, strict=True):
        require(role in symbol and a == -4 and k == (9 if target > 0x6400000 else 4)
                and dest(x, va, n) == target, 'edge')
        masks.append(dict(offset=n, kind=k, addend=a, width=4))
    prior = here.parents[1]/'RE-001-node115-foundation-modified-time/records.json'
    old, = json.loads(prior.read_text(encoding="utf-8"))['unmatched']
    require(old['start'] == va and old['relocations'] ==
            [dict(offset=n, kind=k, addend=a) for n,k,a,_ in edges], 'old masks')
    before = compare(bytes.fromhex(old['source']), x, masks)
    print('before', old['source'], before)
    require(before['non_relocation_difference_offsets'] == [23,58], 'baseline')
    result = compare(b, x, masks)
    require(result['relocation_qualified'], 'new match')
    for i in range(len(x)):
        bad = bytearray(x)
        bad[i] ^= 1
        require(not compare(b, bad, masks)['relocation_qualified'] or
                any(dest(bad, va, e[0]) != role[1] for e, role in zip(edges, roles)),
                'mutation')
    print(json.dumps(dict(start=va, end=va+len(x), source_sha256=sha(b),
                          target_sha256=sha(x), relocations=masks, targets=roles,
                          rejected=len(x), **result), sort_keys=True))


if __name__ == '__main__':
    main()
