"""Follow the four #115 PerpDex cleanup edges to the same Book destructor."""
import io
import json
from pathlib import Path
import re
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
PRIOR = HERE.parent/'RE-010-dex-perpdex-json'
P = runpy.run_path(str(PRIOR/'census.py'))
from tree import ELFFile, bp, digest, eh_frame_records, read, require, unwind

A = 0x3d964d0
CALLS = [3345, 3761, 8341, 8641]
DEST = [
    0x392cf70, 0x458ba10, 0x64df4a0, 0x392cf70, 0x458ba10, 0x64df4a0,
    0x64df4a0, 0x64df4a0, 0x3d90bd0, 0x64df4a0, 0x64df4a0, 0x392feb0,
    0x458e360, 0x64df4a0, 0x647a820, 0x647a910, 0x64df520, 0x64df4a0,
    0x63f0a50, 0x64df4a0, 0x3d967e0, 0x3d85cf0, 0x64df4c0, 0x64df4a0,
    0x3d90bd0, 0x3d82e40, 0x3d856c0, 0x63f0a50, 0x64df4c0,
]
LOCATIONS = {0x647a820: (2489, 9), 0x647a910: (169, 43)}
fields = P['fields']


def collect(folder):
    # Replay the parent, including its four placed edges and resume import.
    pool, report = P['collect'](folder)
    require(pool == (PRIOR/'bodies.bin').read_bytes(), 'parent code changed')
    parent = json.loads(report)['windows'][0]
    require(parent['start'] == P['STRUCT'], 'parent')
    raw = Path('artifacts/node/115/hl-node').read_bytes()
    require(digest(raw) == P['SHA'], 'node #115')
    elf = ELFFile(io.BytesIO(raw))
    frames = {r['start']: r for r in eh_frame_records(raw)[1]}
    relative = {o: a for o, k, a in struct.iter_unpack('<QQq', elf.get_section_by_name('.rela.dyn').data()) if k == 8}
    local, defs = P['load'](folder)

    def resolve(obj, name):
        key = name.removeprefix('.text.')
        return local.get((obj, key), defs.get(key))

    def check(a, item):
        obj, sec, sym = item
        f = frames[a]
        src = sec.data()
        tgt = read(elf, a, f['end']-a, '.text')
        require(sym['st_info']['type'] == 'STT_FUNC' and sym['st_value'] == 0 and
                sym['st_size'] == len(src) == len(tgt), ('extent', hex(a)))
        rel = [r for r, _ in fields(obj, sec)]
        cmp = bp.compare(src, tgt, rel)
        require(cmp['relocation_qualified'], ('fixed', hex(a)))
        return dict(start=a, end=f['end'], frame=f, linkage=sym.name, body_sha256=digest(src),
                    target_body_sha256=digest(tgt), comparison=cmp, relocations=rel,
                    unwind=unwind(elf, f, sym.name, obj, sec))

    (caller, section, _), = [v for (_, n), v in local.items() if 'PerpDex' in n
                             and 'deserialize_struct' in n and 'StrRead' in n]
    offsets = [r['offset'] for r, addr in zip(parent['relocations'], parent['destinations'], strict=True)
               if addr == A]
    require(offsets == CALLS, 'parent edges')
    links = [resolve(caller, r['symbol']) for r, _ in fields(caller, section) if r['offset'] in offsets]
    require(len(links) == 4 and all(item == links[0] for item in links), 'different book drops')
    obj, sec, sym = links[0]
    require(all(x in sym.name for x in ('drop_in_place', '4BookNt', '10PerpMarket')), 'book')
    alt, = [v[1].data() for (_, n), v in local.items() if n == sym.name.split('.llvm.')[0]]
    require(len(alt) == 837, 'alternate cleanup')
    rec = check(A, links[0])
    rec.update(component='foundation', dependency='rust-core', offset=0,
               symbol='drop_in_place<Book<PerpMarket>> from PerpDex JSON', destinations=DEST)
    src = sec.data()
    tgt = read(elf, A, len(src), '.text')
    placed = bytearray(src)
    helpers, locations, slots = {}, {}, {}
    rel = rec['relocations']
    for j, (r, dest) in enumerate(zip(rel, DEST, strict=True)):
        i, k, name = r['offset'], r['kind'], r['symbol']
        require(r['addend'] == -4 and src[i:i+4] == bytes(4), 'rel32')
        require(not bp.compare(src, tgt, rel[:j] + rel[j+1:])['relocation_qualified'], 'omission')
        struct.pack_into('<i', placed, i, dest-A-i-4)
        if dest in LOCATIONS:
            require(k == 2, 'location PC32')
            owner, loc, _ = resolve(obj, name)
            (ref, text), = fields(owner, loc)
            data = loc.data()
            size, line, col = struct.unpack_from('<QII', data, 8)
            start = ref['symbol_offset'] + ref['addend']
            path = text.data()[start:start+size]
            require(ref['kind'] == 1 and ref['offset'] == 0 and len(data) == 24 and
                    data == read(elf, dest, 24, '.data.rel.ro') and (line, col) == LOCATIONS[dest]
                    and path == read(elf, relative[dest], size, '.rodata')
                    == b'/home/ubuntu/hl/code_Mainnet/z_vendor/hashbrown-0.15.2/src/raw/mod.rs', 'location')
            locations[dest] = dict(raw=data.hex(), address=relative[dest], path=path.decode())
        elif dest in P['SLOTS']:
            va, token = P['SLOTS'][dest]
            require(k == 9 and relative[dest] == va and token in name, 'GOT')
            slots[dest] = [va, name]
        elif dest == 0x63f0a50:
            require(k == 4 and name == '_Unwind_Resume', 'PLT')
        else:
            require(k == 4, 'callee')
            item = check(dest, resolve(obj, name))
            require(helpers.setdefault(dest, item) == item, 'shared callee')
    require(len(helpers) == 9 and placed == tgt, 'placement')
    for i in range(len(src)):
        bad = placed.copy()
        bad[i] ^= 1
        masked = any(r['offset'] <= i < r['offset']+4 for r in rel)
        require(bad != tgt and bp.compare(src, bad, rel)['relocation_qualified'] == masked, 'mutation')
    require(not bp.compare(src, read(elf, A+1, len(src), '.text'), rel)['relocation_qualified'], 'shift')
    print(hex(A), len(src), 'raw', rec['comparison']['raw_equal_bytes'], 'fixed',
          rec['comparison']['non_relocation_bytes'], 'fields', len(rel), 'alternate', len(alt))
    print('four edges', offsets, 'helper comparisons', [hex(a) for a in helpers])
    print('CFI, LSDA, locations, GOT, placement, omissions, byte mutations and shifted start passed')
    doc = dict(target_sha256=P['SHA'], windows=[rec], helpers=helpers, slots=slots, locations=locations,
               caller=parent['start'], caller_offsets=offsets, alternate_sha256=digest(alt))
    text = json.dumps(doc, sort_keys=True, separators=(',', ':'))
    return src, re.sub(r'\.llvm\.\d+', '.llvm', text) + '\n'


if __name__ == '__main__':
    if sys.argv[1:] == ['--register']:
        P['register'].__globals__['HERE'] = HERE
        P['register']()
    else:
        body, report = collect(Path(sys.argv[1])/'first')
        if sys.argv[2:] == ['--write']:
            (HERE/'bodies.bin').write_bytes(body)
            (HERE/'census.json').write_text(report, encoding="utf-8")
        else:
            require(not sys.argv[2:] and body == (HERE/'bodies.bin').read_bytes()
                    and report == (HERE/'census.json').read_text(encoding="utf-8"), 'stale packet')
