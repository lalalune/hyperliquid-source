"""RE-005 #3912. Predict Action writer relocations from disjoint writer FDEs."""
import argparse
from collections import Counter, defaultdict
from functools import lru_cache
import json
import os
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
sys.path.insert(0, str(HERE.parent / 'RE-010-alt-action-serializers'))
import rebuild as rust
from byte_progress import compare, digest, require
from byte_windows_io import replace_windows

# Build configurations are separate symbol namespaces, including LLVM suffixes.
BUILDS = [('DEFAULT24', '', 24), ('DEFAULT6', '', 6)]
WITNESSES = {0x24064f0, 0x24066a0, 0x2406800, 0x2406a50, 0x24078f0,
             0x2408240, 0x2408930, 0x240a9f0, 0x240abc0, 0x240b830,
             0x240d010, 0x24096e0, 0x240ad50, 0x2411470, 0x240d9d0, 0x240cae0,
             0x2408440, 0x2412830, 0x240d140}
ARCHIVE = json.loads((rust.HERE / 'comparison.json').read_bytes())['records']
OBJECTS = (rust.HERE / 'bodies.bin').read_bytes()
ROWS = {r['start']: r for r in ARCHIVE
        if 0x24064f0 <= r['start'] <= 0x2413d30 and 'Action' in r['symbol']
        # Added by the later separate-unit search, outside the two measured cohorts.
        and r['start'] not in (0x2406da0, 0x2413520)}


def original(r):
    start = r['source_offset']
    b = OBJECTS[start:start + r['end'] - r['start']]
    require(digest(b) == r['source_body_sha256'], 'unlinked body changed')
    return b


def extract(build, functions, out):
    """Recover full symbol alternatives without reading the node."""
    index = defaultdict(list)
    for name, body, fields in functions:
        index[rust.short(name), digest(body)].append((name, body, fields))
    for va, r in ROWS.items():
        for name, b, fields in index[r['symbol'], r['source_body_sha256']]:
            if b != original(r) or [f for f, _ in fields] != r['relocations']:
                continue
            refs = [[k, rust.short(v) if k == 'symbol' else v] for _, (k, v) in fields]
            if refs == r['refers']:
                names = [v for _, (k, v) in fields if k == 'symbol']
                out.setdefault(str(va), []).append([build, name, names])


def compile_sources(directory):
    os.environ['CARGO_BUILD_JOBS'] = '4'
    out = {}
    rust.FIXED.symlink_to(ROOT)
    try:
        for build, features, units in BUILDS:
            extract(build, rust.build(directory / build, features, units), out)
    finally:
        rust.FIXED.unlink()
    return out


def keys(r, options):
    iters = [(build, iter(names)) for build, _, names in options]
    for i, (f, (kind, value)) in enumerate(zip(r['relocations'], r['refers'], strict=True)):
        require(f['addend'] == -4 and f['width'] == 4, 'unsupported operand')
        if kind == 'symbol':
            yield {(build, f['kind'], next(names)) for build, names in iters}
        elif kind == 'bytes':
            yield {('literal', value)}
        elif kind == 'data':
            # PC32 Location preceding the specific panic GOT reference.
            token, callee = r['refers'][i + 1]
            require(token == 'symbol' and 'panic' in callee and r['relocations'][i + 1]['kind'] == 9,
                    'not a panic site')
            yield {('location', callee)}
        else:
            yield set()
    require(all(next(names, None) is None for _, names in iters), 'extra symbols')


def predict(image, options, held):
    """The only text inputs here are the reserved callers."""
    pool = defaultdict(set)
    for va in sorted(WITNESSES):
        r = ROWS[va]
        require(image.ends[va] == r['end'] and
                compare(original(r), image.body(va), r['relocations'])['relocation_qualified'],
                'witness code mismatch')
        for field, ref, roles in zip(r['relocations'], r['refers'], keys(r, options.get(va, [])), strict=True):
            off = field['offset']
            dest = image.operand(va, off)
            require(rust.refers(image, va, off, ref) is not False, 'wrong witness data')
            if field['kind'] == 4:
                require(dest in image.ends, 'witness call outside FDE starts')
            for role in roles:
                pool[role].add((dest, va, off))

    ro = next(s for s in image.sections if s['name'] == '.rodata')
    base = ro['address']
    data = image.at(base, ro['size'])

    # Select the most populated 4 KiB literal page among witnesses, plus its successor.
    pages = Counter(dest // 4096 for role, hits in pool.items() if role[0] == 'literal'
                    for dest in {h[0] for h in hits})
    page = pages.most_common(1)[0][0] * 4096
    local = image.at(page, 8192)
    tables = defaultdict(list)
    needed = {va + q[1][0] for va in held for q in ROWS[va]['refers'] if q[0] == 'table'}
    for i, (delta,) in enumerate(struct.iter_unpack('<i', data)):
        addr = base + i * 4
        if addr + delta in needed:
            tables[addr + delta].append(addr)

    @lru_cache(None)
    def unique_literal(literal):
        if len(literal) < 3:
            return None
        pos = data.find(literal)
        if pos >= 0 and data.find(literal, pos + 1) < 0:
            return base + pos
        pos = local.find(literal)
        if pos >= 0 and local.find(literal, pos + 1) < 0:
            return page + pos

    plans = {}
    for va in held:
        r = ROWS[va]
        plan = []
        for roles, (kind, value) in zip(keys(r, options[va]), r['refers'], strict=True):
            hits = sorted({entry for role in roles for entry in pool[role]})
            dest = hits[0][0] if hits and hits[0][0] == hits[-1][0] else None
            if not hits and roles and next(iter(roles))[0] == 'literal':
                dest = unique_literal(bytes.fromhex(next(iter(roles))[1]))
            if kind == 'table':
                candidates = [a for a in tables[va + value[0]]
                              if image.at(a, 4 * len(value)) ==
                              b''.join(struct.pack('<i', va + rel - a) for rel in value)]
                if len(candidates) == 1:
                    dest = candidates[0]
            plan.append([dest, [list(h[1:]) for h in hits]])
        plans[va] = plan
    return plans


def measure(symbols):
    options = {int(k): v for k, v in symbols.items()}
    held = sorted(options.keys() - WITNESSES)
    require(WITNESSES <= ROWS.keys() and len(ROWS) == 75, 'wrong source cohort')
    image = rust.Image(rust.NODE.read_bytes())
    fdes = {r['start']: r for r in rust.eh_frame_records(image.data)[1]}
    for va, row in ROWS.items():
        require(image.ends[va] == row['end'] and row['basis'] == 'literals', 'extent or basis changed')
    plans = predict(image, options, held)
    # Repeat after overwriting complete held FDEs in memory, including all their operands.
    text = next(s for s in image.sections if s['name'] == '.text')
    clean = image.data
    damaged = bytearray(clean)
    for va in held:
        at = text['offset'] + va - text['address']
        size = image.ends[va] - va
        damaged[at:at + size] = b'\xff' * size
    image.data = bytes(damaged)
    require(predict(image, options, held) == plans, 'prediction read held code')
    image.data = clean

    records, output = [], bytearray()
    counts = Counter()
    residual = Counter()
    for va in held:
        r = ROWS[va]
        body = original(r)
        target = image.body(va)
        before = compare(body, target, r['relocations'])
        require(before['relocation_qualified'], 'new mismatch outside object fields')
        linked = bytearray(body)
        open_fields, fields = [], []
        for f, ref, (dest, witnesses) in zip(r['relocations'], r['refers'], plans[va], strict=True):
            off = f['offset']
            actual = image.operand(va, off)
            require(linked[off:off + 4] == bytes(4), 'nonzero RELA field')
            require(rust.refers(image, va, off, ref) is not False, 'table or literal mismatch')
            if f['kind'] == 4:
                require(actual in fdes, 'call outside known FDEs')
            if dest is None:
                open_fields.append(f)
                residual[ref[0]] += 1
            else:
                require(dest == actual, f'refuted prediction {va:#x}+{off}')
                struct.pack_into('<i', linked, off, dest - va - off - 4)
                require(struct.pack('<i', dest + 8 - va - off - 4) != target[off:off + 4], 'shift survived')
                counts[{2:ref[0], 4:'PLT32', 9:'GOTPCREL'}[f['kind']]] += 1
            fields.append(dict(offset=off, predicted=dest, actual=actual, peers=witnesses))
        after = compare(linked, target, open_fields)
        require(after['relocation_qualified'] and after['raw_equal_bytes'] > before['raw_equal_bytes'],
                'no improvement')
        require(not compare(bytes([linked[0] ^ 1]) + linked[1:], target, open_fields)['relocation_qualified'],
                'instruction corruption survived')
        records.append(dict(**fdes[va], symbol=r['symbol'], source_offset=len(output),
                            source_body_sha256=digest(linked), target_body_sha256=digest(target),
                            unlinked_sha256=digest(body), before=before, after=after,
                            fields=fields, relocations=open_fields))
        output.extend(linked)
    stats = dict(windows=len(held), size=len(output), placed=dict(counts), residual=dict(residual),
                 raw_equal=sum(x['after']['raw_equal'] for x in records),
                 equal_bytes=[sum(x[key]['raw_equal_bytes'] for x in records) for key in ('before','after')],
                 shifts_rejected=sum(counts.values()), mutations_rejected=len(held))
    return dict(target_sha256=rust.SHA, summary=stats, witnesses=sorted(WITNESSES),
                no_build_match=sorted(ROWS.keys() - options.keys()), records=records), bytes(output)


def register(doc, image):
    evidence = REL + '/comparison.json'
    updates = {}
    for i, rec in enumerate(doc['records']):
        va = rec['start']
        require(va not in rust.reused(ARCHIVE), 'already reused body')
        r = ROWS[va]
        base = rust.window(ARCHIVE.index(r), r, image)
        new = dict(base, prior_candidate=base, evidence=evidence,
                   source=dict(path=REL + '/placed.bin', encoding='binary', offset=rec['source_offset'],
                               body_sha256=rec['source_body_sha256']),
                   boundary_basis=base['boundary_basis'] + '; held-out Action peers and .rodata placements',
                   relocations=dict(path=evidence, pointer=['records', i, 'relocations'])
                   if rec['relocations'] else None)
        updates[base['id']] = new
    shard = {w['id']: w for w in json.loads(rust.SHARD.read_bytes())['windows']}
    for key, new in updates.items():
        require(shard[key] in (new, new['prior_candidate']), 'concurrent change to ' + key)
    pins = json.loads((ROOT / 'research/byte-windows.json').read_bytes())['evidence_sha256']
    for name in ('comparison.json', 'placed.bin', 'symbols.json'):
        pins[REL + '/' + name] = digest((HERE / name).read_bytes())
    replace_windows(ROOT, updates, pins)


def encode(obj):
    return (json.dumps(obj, sort_keys=True, separators=(',', ':')) + '\n').encode()


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--build', type=Path, help='empty build directory under work/')
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    symbols = compile_sources(args.build) if args.build else json.loads((HERE / 'symbols.json').read_bytes())
    doc, data = measure(symbols)
    for name, content in [('symbols.json', encode(symbols)), ('comparison.json', encode(doc)), ('placed.bin', data)]:
        if args.write:
            (HERE / name).write_bytes(content)
        else:
            require((HERE / name).read_bytes() == content, name + ' differs')
    print(rust.SHA, json.dumps(doc['summary'], sort_keys=True))
    if args.register:
        image = rust.Image(rust.NODE.read_bytes())
        register(doc, image)
