"""RE-005 #3912. Place the closed subset of vote-ordering comparisons in the upper Action band."""
import argparse
import json
import struct
import subprocess
import sys
from collections import Counter
from hashlib import sha256
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
BASE = ROOT / 'research/work-items/RE-001-node115-alt-vote-ordering'
sys.path[:0] = [str(BASE), str(ROOT / 'tools')]
import rebuild as V
from byte_windows_io import replace_windows
from byte_progress import require
from elf_index import sections

SHARD = ROOT / 'research/byte-windows/fp-action-wire.json'
INDEX = ROOT / 'research/byte-windows.json'


def digest(data):
    return sha256(data).hexdigest()


def section(data, name):
    s, = [x for x in sections(data) if x['name'] == name]
    return s['address'], data[s['offset']:s['offset']+s['size']]


def frame(data, fde, size):
    base, raw = section(data, '.eh_frame')
    def record(va):
        i = va - base
        return raw[i:i+4+struct.unpack_from('<I', raw, i)[0]]
    cie, f = record(fde['cie']), record(fde['fde'])
    require(fde['end']-fde['start'] == size and fde['lsda'] is None and
            cie[9:12] == b'zR\0' and f[16] == 0, 'frame format')
    return dict(cie=cie.hex(), instructions=f[17:].hex())


def rebuild(directory, functions):
    objects = V.functions(directory.resolve())
    path = directory / 'release/vote_ordering_probe'
    data = path.read_bytes()
    frames = {r['start']: r for r in V.insert.fde_extents(data)[1]}
    linked = {}
    for line in subprocess.check_output(['nm', '-S', path], text=True).splitlines():
        cols = line.split()
        if len(cols) == 4 and cols[2] in ('t', 'T'):
            name = V.portable(cols[3])
            if name in functions:
                linked[name] = int(cols[0], 16), int(cols[1], 16)
    output = {}
    for name in functions:
        code, fields, lsda = V.describe(objects[name])
        va, size = linked[name]
        require(size == len(code) and not lsda, 'linked symbol or LSDA')
        output[name] = code, fields, frame(data, frames[va], size)
    return output


def select(doc):
    # Fixed census, with only start, extent and function index used from target records.
    funcs = doc['functions']
    pool = {r['start']: funcs[r['function']] for r in doc['records']
            if 0x4d3ad70 <= r['start'] < 0x4fb98e7 and funcs[r['function']]['relocations']}
    # Require every direct child to have a compiled body in the same set.
    while True:
        names = {f['symbol'] for f in pool.values()}
        keep = {a: f for a, f in pool.items() if all(
            r['kind'] != 4 or r['symbol'] in names for r in f['relocations'])}
        if len(keep) == len(pool):
            return keep
        pool = keep


def locate_switch(rodata, base, start, entries):
    # The difference of consecutive words cancels the as-yet unknown base.
    delta = entries[1] - entries[0]
    hits = []
    for at in range(0, len(rodata)-4*len(entries)+1, 4):
        first, second = struct.unpack_from('<ii', rodata, at)
        if second-first == delta and first+base+at == start+entries[0]:
            words = struct.unpack_from(f'<{len(entries)}i', rodata, at)
            if all(word+at+base == start+arm for word, arm in zip(words, entries, strict=True)):
                hits.append(base+at)
    return hits


def propose(image, pool, compiled):
    base, rodata = section(image.data, '.rodata')
    got, slots = section(image.data, '.got')
    bindings = {}
    for name in ('memcmp', 'bcmp'):
        slot, = [s for s, n in image.imports.items() if n == name and got <= s < got+len(slots)]
        bindings[name] = slot
    predictions = {}
    for start, f in pool.items():
        code, fields, _ = compiled[f['symbol']]
        out = bytearray(code)
        placements = []
        for r in fields:
            offset, name, kind = r['offset'], r['symbol'], r['kind']
            require(r['addend'] == -4 and out[offset:offset+4] == bytes(4), 'object relocation')
            if kind == 9:
                dest = bindings[name]
            elif kind == 4:
                # Choose by proximity among instances of the exact compiler symbol.
                matches = [a for a, g in pool.items() if g['symbol'] == name]
                dest = min(matches, key=lambda a: abs(start-a))
                require(sum(abs(a-start) == abs(dest-start) for a in matches) == 1, 'tied callee')
            else:
                require(kind == 2 and name == 'constant', 'unsupported reference')
                entries = r['constant']['switch']
                dest, = locate_switch(rodata, base, start, entries)
            struct.pack_into('<i', out, offset, dest - start - offset - 4)
            placements.append(dict(offset=offset, destination=dest, kind=kind))
        predictions[start] = bytes(out), placements
    return predictions


def register(records, pins):
    current = {w['start']: w for w in json.loads(SHARD.read_bytes())['windows']}
    updates = {}
    for r in records:
        w = current[r['start']]
        if w['evidence'] == REL+'/comparison.json':
            w = w['prior_candidate']
        require(w['component'] == 'action-wire' and not w.get('dependency') and w['end'] == r['end'] and
                w['target_body_sha256'] == r['placed_sha256'] and w['source']['body_sha256'] == r['object_sha256']
                and w['evidence'] == str(BASE.relative_to(ROOT) / 'records.json'), 'changed registration')
        source = dict(path=REL+'/placed.bin', encoding='binary', offset=r['offset'],
                      length=r['end']-r['start'], body_sha256=r['placed_sha256'])
        updates[w['id']] = dict(w, source=source, prior_candidate=w, evidence=REL+'/comparison.json',
                                relocations=None, boundary_basis=w['boundary_basis']+
                                '; all displacements placed, CIE and CFI programs equal')
    index = json.loads(INDEX.read_bytes())
    replace_windows(ROOT, updates, {**index['evidence_sha256'], **pins})
    after = json.loads(SHARD.read_bytes())['windows']
    require(all(w in after for w in updates.values()), 'shard update')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--builds', nargs=2, type=Path)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    image = V.insert.Target()
    doc = json.loads((BASE/'records.json').read_bytes())
    require(doc['target_sha256'] == V.insert.SHA, 'census digest')
    pool = select(doc)
    functions = {f['symbol']: f for f in pool.values()}
    require(len(pool) == 40, 'scope')
    if args.builds:
        a, b = args.builds
        compiled = rebuild(a, functions)
        require(a.resolve() != b.resolve() and compiled == rebuild(b, functions), 'build pair')
        print('Both clean builds agree in code, relocation descriptions and frame programs.')
    else:
        require(not args.write and not args.register, 'regeneration requires two builds')
        evidence = json.loads((HERE/'comparison.json').read_bytes())
        compiled = {}
    archive = (BASE/'bodies.bin').read_bytes()
    for name, f in functions.items():
        pos = f['source_offset']
        code = archive[pos:pos+f['length']]
        if not args.builds:
            compiled[name] = code, f['relocations'], evidence['frames'][name]
        require(compiled[name][:2] == (code, f['relocations']), 'original compiled body')
    original = image.data
    trials = []
    try:
        for pad in (0, 255):
            image.data = bytearray(original)
            for start, f in pool.items():
                at = image.offset(start)
                image.data[at:at+f['length']] = bytes([pad])*f['length']
            trials.append(propose(image, pool, compiled))
    finally:
        image.data = original
    require(trials[0] == trials[1], 'prediction depends on measured bytes')
    output, records, counts = bytearray(), [], Counter()
    alternatives = 0
    for start, (linked, sites) in trials[0].items():
        name = pool[start]['symbol']
        body, fields, unwind = compiled[name]
        target = image.body(start)
        require(linked == target, f'{start:#x} differs')
        require(unwind == frame(image.data, image.fdes[start], len(body)), f'{start:#x} frame')
        for site, field in zip(sites, fields, strict=True):
            counts[str(site['kind'])] += 1
            off = site['offset']
            wrong = bytearray(linked)
            wrong[off] ^= 1
            require(wrong != target, 'field mutation')
            if site['kind'] == 4:
                require(site['destination'] in trials[0], 'outside direct call')
            if site['kind'] in (4, 9):
                if site['kind'] == 9:
                    others = {p['destination'] for _, refs in trials[0].values() for p in refs if p['kind'] == 9}
                else:
                    others = {a for a, f in pool.items() if f['symbol'] == field['symbol']}
                for dest in others - {site['destination']}:
                    alt = bytearray(linked)
                    struct.pack_into('<i', alt, off, dest-start-off-4)
                    require(alt != target, 'alternative binding')
                    alternatives += 1
            if site['kind'] == 2:
                bad = field['constant']['switch'].copy()
                bad[-1] += 1
                base, rodata = section(image.data, '.rodata')
                require(not locate_switch(rodata, base, start, bad), 'changed last arm')
        for off in (0, len(body)-1):
            wrong = bytearray(linked)
            wrong[off] ^= 1
            require(wrong != target, 'endpoint mutation')
        require(linked[:-1] != target and linked + bytes(1) != target, 'length controls')
        records.append(dict(start=start, end=start+len(body), symbol=name, offset=len(output),
                            object_sha256=digest(body), placed_sha256=digest(linked), placements=sites,
                            raw_before=sum(x == y for x, y in zip(body, target, strict=True))))
        output.extend(linked)
    print(V.insert.SHA, len(records), 'FDEs', len(compiled), 'compiler symbols', sum(r['raw_before'] for r in records),
          'raw before', len(output), 'raw placed', dict(counts))
    print('Alternative helper/import destinations rejected', alternatives)
    print('00/ff stable. All frame programs equal, no LSDA. Rejected every field mutation, changed final switch arms,',
          'flipped endpoints and +/-1 lengths.')
    require(len({r['placed_sha256'] for r in records}) == len(records), 'duplicate body')
    result = dict(target_sha256=V.insert.SHA, frames={n: c[2] for n,c in compiled.items()}, records=records)
    pins = {}
    for filename, data in [('placed.bin', output), ('comparison.json', (json.dumps(result, indent=1, sort_keys=True)+'\n').encode())]:
        path = HERE/filename
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes() == data, filename)
        pins[f'{REL}/{filename}'] = digest(data)
    if args.register:
        register(records, pins)


if __name__ == '__main__':
    main()
