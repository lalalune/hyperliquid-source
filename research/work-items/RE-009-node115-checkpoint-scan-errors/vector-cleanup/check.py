"""Check all three deferred destruction roles on the vector-returning scan."""
import json
import sys
from pathlib import Path

parent = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(parent / 'diagnostic-construct'))
from check import SHA256, compare, dest, graph, load_image, require, sha
from verify import import_name, relative

im = load_image()
print('RE-009 Linux x86-64 #115', SHA256, sys.version.split()[0])
build = graph(sys.argv[1])
require(build == graph(sys.argv[2]), 'build drift')
old = {r['start']: r for r in json.loads((parent/'records.json').read_text(encoding="utf-8"))['records']}
rel = im.relative()


def body(va):
    p = im.offset(va)
    return im.blob[p:p + im.exact_fde(va)[1] - va]


def call(va, site, target):
    x = body(va)
    n = site - va
    require(x[n] == 232 and dest(x, va, n+1) == target, 'call')
    print(hex(site), x[n:n+5].hex(), hex(target))


for site in (0x4468f24, 0x4469535, 0x44696e3):
    call(0x4468e30, site, 0x43030c0)
call(0x43030c0, 0x4303101, 0x4303220)
call(0x4303220, 0x43032b4, 0x4230e90)
table = dest(body(0x4303220), 0x4303220, 8)
require(table == 0x6484648 and rel[table] == 0x3f46c90 and
        rel[table+32] == 0x3f46d80, 'drop slots')
require(rel[0x64df4a0] == 0x635de30 and
        import_name(im, relative(im, 0x63f0a50, b'\xff\x25'), True) == '_Unwind_Resume',
        'allocator or resume')
print('table', hex(table), 'allocator', hex(rel[0x64df4a0]), 'resume PLT 0x63f0a50')
rows = []
for index, va, frees in [(2, 0x4230e90, 2), (3, rel[table], 4), (7, rel[table+32], 2)]:
    (label, b, fields), names = build[1][index]
    x = body(va)
    prior = old[va]
    require(prior['target_body_sha256'] == sha(x) and prior['comparison'] is None
            and prior['source_size'] + 6 == len(x), 'baseline')
    print(hex(va), label.split('17h')[0], prior['source_size'], len(b), b.hex(), x.hex(), names)
    require([(k,a) for _,k,a in fields] == [(4,-4)] + [(9,-4)]*frees + [(4,-4)]
            and [n for n,_,_ in fields] == [n for n,_ in names], 'RELA')
    require('LazyLock' in names[0][1] and [s for _,s in names[1:]] ==
            ['_rjem_sdallocx']*frees + ['_Unwind_Resume'], 'symbol')
    masks = [dict(offset=n, kind=k, addend=a, width=4) for n,k,a in fields]
    targets = [0x3f80af0] + [0x64df4a0]*frees + [0x63f0a50]

    def matches(data):
        return (compare(b, data, masks)['relocation_qualified'] and
                [dest(data, va, n) for n,_,_ in fields] == targets)

    require(matches(x), 'body or destination')
    for n in range(len(x)):
        corrupt = bytearray(x)
        corrupt[n] ^= 1
        require(not matches(corrupt), 'mutation survived')
    print('rejected one bit per byte', len(x))
    rows.append(dict(start=va, end=va+len(x), source_sha256=sha(b), target_sha256=sha(x),
                     relocations=masks, targets=targets, **compare(b, x, masks)))
print(json.dumps(rows, sort_keys=True))
