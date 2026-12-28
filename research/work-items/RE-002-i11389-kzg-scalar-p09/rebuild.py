"""revm-precompile 36.0.3 KZG point evaluation (blst backend): read_scalar_canonical and Crypto::verify_kzg_proof, compared with node #115 0x5c1aec0 and 0x5bebb30.

Without arguments: replay bodies.bin and comparison.json against the target.
--build DIR compiles the harness and searches the target functions that no other packet holds; the
result must equal the stored record. With --write it replaces the record and registers the windows.

The harness is the published crates (revm-precompile 36.0.3, blst 0.3.17) with zeroize 1.8.2; no stand-in
types. #115 names a private fork (z_forks/revm-precompile); the bytes of these two functions equal the
published source outside relocations.
"""
import argparse
import collections
import json
import os
from pathlib import Path
import re
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'RE-002-i3929-json-collect-seq-p10'))

from json_seq_elf import PC32, SHA, Image, Objects, blank
from byte_progress import compare, digest, load_registry, require

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
SHARD = ROOT / "research/byte-windows/dep-kzg-scalar-p09.json"
TRIPLE = "x86_64-unknown-linux-gnu"
PREFIX = "node115-kzg-scalar-p09-"
PLT32, GOT_KINDS = 4, (9, 41, 42)
EXPECT = dict()
EXPECT[0x5c1aec0] = ("revm_precompile::kzg_point_evaluation::blst::read_scalar_canonical", "evm",
                     "called twice through GOT slot 0x64ec2a0 from Crypto::verify_kzg_proof 0x5bebb30")
EXPECT[0x5bebb30] = ("revm_precompile::interface::Crypto>::verify_kzg_proof", "evm",
                     "default trait method, blst backend")
NAMES = {}
STAND_IN = re.compile(r'^\b\B')
ROLES = ('got', 'location', 'bytes', 'data', 'callee', 'library', 'stand-in', 'plt')


def tail(path):
    """src/ser.rs for any checkout of a crate."""
    return path[path.rindex('/src/') + 1:] if '/src/' in path else path


def clean(symbol):
    """Demangled symbol; crate hashes, local suffixes and the instantiating crate are dropped."""
    if symbol not in NAMES:
        demangle([symbol])
    return NAMES[symbol]


def demangle(symbols):
    plain = [re.sub(r'\.llvm\.\d+', '', s) for s in symbols]
    out = subprocess.run(['c++filt'], input='\n'.join(plain) + '\n', capture_output=True, text=True, check=True).stdout.splitlines()
    NAMES.update((s, re.sub(r'\[[0-9a-f]+\]', '', line)) for s, line in zip(symbols, out, strict=True))


def section_of(image, address):
    '''Output section of a relocated constant (a vtable); its contents are not compared.'''
    return next((s['name'] for s in image.sections if s['address'] and s['address'] <= address < s['address'] + s['size']), None)


def where(image, start, field):
    '''Operand address. A PC32 constant reference may fold its offset into the section symbol's addend
    (verify_kzg_proof has one with addend +188); its field still ends the instruction, so the address is P + 4 + disp.'''
    if field['kind'] == PC32 and field['addend'] > -4:
        field = dict(field, addend=-4)
    return image.operand(start, field)


def operands(objects, name):
    """Objects.operands, except that a data symbol defined in another object and referenced with an
    offset (addend + 4 > 0) yields its bytes from that offset: Objects.data holds them from offset 0."""
    for (field, raw), (_, what) in zip(objects.functions[name][1], objects.operands(name), strict=True):
        if raw[0] == 'symbol' and what is not raw and what[0] == 'bytes' and field['addend'] > -4:
            what = ('bytes', what[1][2 * (field['addend'] + 4):])
        yield field, what


def check(image, objects, name, start):
    """Compare one compiled function with the target function at start and bind every operand.

    The node keeps several local copies of some library functions (itoa's u64 writer, for one), so
    one symbol may have several destinations, but only where each holds the code of that symbol.
    """
    body, rows = objects.functions[name]
    require(compare(body, image.body(start), [f for f, _ in rows])['relocation_qualified'], 'code differs')
    bound, seen = [], {}
    for field, (kind, value) in operands(objects, name):
        require(field['kind'] in (PC32, PLT32) + GOT_KINDS and (field['addend'] == -4 or (field['kind'] == PC32 and kind == 'bytes')), 'relocation kind')
        address = where(image, start, field)
        row = dict(offset=field['offset'], address=hex(address))
        if field['kind'] in GOT_KINDS:
            slot = image.slots.get(address)
            require(slot is not None and kind == 'symbol', 'GOT slot')
            require(isinstance(slot, int) or slot == value, 'dynamic symbol')
            row.update(role='got', value=hex(slot) if isinstance(slot, int) else slot, symbol=value)
            address = slot
        elif kind == 'location':
            theirs = image.location(address)
            require([tail(theirs[0])] + theirs[1:] == [tail(value[0])] + value[1:], 'panic location')
            row.update(role='location', value=theirs)
        elif kind == 'bytes':
            want = bytes.fromhex(value)
            require(want and image.at(address, len(want)) == want, 'constant')
            row.update(role='bytes', value=value)
        elif kind == 'data':
            section = section_of(image, address)
            require(section == '.data.rel.ro', 'data section')
            row.update(role='data', value=section)
        else:
            require(kind == 'symbol', 'operand ' + kind)
            if address not in image.ends:
                require(bool(re.search('memcpy|bcmp|_Unwind_Resume', value)), f'callee start {clean(value)[:80]}')
                row.update(role='plt', symbol=value)
            elif STAND_IN.search(clean(value)) or value not in objects.functions:
                row.update(role='stand-in' if STAND_IN.search(clean(value)) else 'library', symbol=value, bytes=image.ends[address] - address)
            else:
                theirs, (ours, inner) = image.body(address), objects.functions[value]
                inner = [f for f, _ in inner]
                row.update(role='callee', symbol=value, bytes=len(theirs),
                           same_code=len(ours) == len(theirs) and blank(ours, inner) == blank(theirs, inner))
                require(row['same_code'] or 'itoa::' not in clean(value), 'integer writer')
        if kind == 'symbol':
            copies = seen.setdefault(clean(value), {})
            copies[address] = row.get('same_code')
            require(len(copies) == 1 or all(copies.values()), 'one symbol, two destinations')
        bound.append(row)
    places = [a for copies in seen.values() for a in copies]
    require(len(set(places)) == len(places), 'two symbols, one destination')
    return bound


def build(directory, reuse):
    if reuse:
        return Objects(directory / 'release/deps')
    require(not directory.exists() or not any(directory.iterdir()), f'{directory} must be new or empty')
    env = dict(os.environ, CARGO_TARGET_DIR=str(directory.resolve()),
               RUSTFLAGS=f'-C save-temps -C symbol-mangling-version=v0 --remap-path-prefix={ROOT}=/src')
    env.pop('CARGO_BUILD_TARGET', None)
    env['CARGO_INCREMENTAL'] = '0'
    subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked', '-p', 'kzg_scalar_bin', '--manifest-path',
                    str(HERE / 'harness/Cargo.toml')], check=True, env=env)
    return Objects(directory / 'release/deps')


def relevant(name):
    return any(EXPECT[k][0] in clean(name) for k in EXPECT)


def search(image, objects, taken):
    """Best candidate per free target function: the one with the most callees of equal code."""
    free = collections.defaultdict(list)
    for start, end in image.ends.items():
        if start not in taken:
            free[end - start].append(start)
    text = next(s for s in image.sections if s['name'] == '.text')
    found, refused = {}, collections.Counter()
    demangle(sorted(objects.functions))
    for name in sorted(objects.functions):
        body, rows = objects.functions[name]
        if len(body) < 128 or not relevant(name):
            continue
        fields = [f for f, _ in rows]
        code = blank(body, fields)
        for start in free.get(len(body), ()):
            if start not in EXPECT or EXPECT[start][0] not in clean(name):
                continue
            if not text['address'] <= start < text['address'] + text['size'] or blank(image.body(start), fields) != code:
                continue
            try:
                bound = check(image, objects, name, start)
            except ValueError as error:
                refused[f'{start:#x} {error}'] += 1
                continue
            rank = sum({True: 1, False: -1, None: 0}[r.get('same_code')] for r in bound)
            old = found.get(start)
            if old is None or rank > old[0]:
                found[start] = (rank, name, bound, (old[3] if old else 0) + 1)
            else:
                found[start] = (*old[:3], old[3] + 1)
    lost = sorted({r.split()[0] for r in refused} - {hex(s) for s in found})
    print('targets refused by the operand check:', lost)
    print('reasons:', dict(collections.Counter(r.split(' ', 1)[1] for r in refused if r.split()[0] in lost)))
    return found


def record(image, objects, found):
    code, placed, records = bytearray(), {}, []
    for start, (_, name, bound, count) in sorted(found.items()):
        body, rows = objects.functions[name]
        if body not in placed:
            placed[body] = len(code)
            code += body
        fields = [f for f, _ in rows]
        for row in bound:
            if 'symbol' in row:
                row['symbol'] = clean(row['symbol'])
        linked = image.body(start)
        records.append(dict(start=start, end=start + len(body), source_offset=placed[body], source_body_sha256=digest(body),
                            target_body_sha256=digest(linked), symbol=clean(name), equal_candidates=count,
                            raw_equal_bytes=compare(body, linked, fields)['raw_equal_bytes'], relocations=fields, operands=bound))
    return bytes(code), records


def replay(image, code, report):
    """Recheck the stored record against the target, with byte, start and operand controls."""
    require(report['bodies_sha256'] == digest(code) and report['target_sha256'] == SHA, 'stored digests')
    total, controls = collections.Counter(), collections.Counter()
    for r in report['records']:
        start, size, fields = r['start'], r['end'] - r['start'], r['relocations']
        body = code[r['source_offset']:r['source_offset'] + size]
        linked = image.body(start)
        require(digest(body) == r['source_body_sha256'] and digest(linked) == r['target_body_sha256'] and len(linked) == size, 'extent')
        metrics = compare(body, linked, fields)
        require(metrics['relocation_qualified'] and metrics['raw_equal_bytes'] == r['raw_equal_bytes'], 'code differs')
        for field, row in zip(fields, r['operands'], strict=True):
            address = where(image, start, field)
            require(field['offset'] == row['offset'] and hex(address) == row['address'], 'operand')
            if row['role'] == 'got':
                slot = image.slots[address]
                require((hex(slot) if isinstance(slot, int) else slot) == row['value'], 'GOT slot')
            elif row['role'] == 'location':
                require(image.location(address) == row['value'], 'panic location')
            elif row['role'] == 'data':
                require(section_of(image, address) == row['value'], 'data section')
            elif row['role'] == 'bytes':
                want = bytes.fromhex(row['value'])
                require(image.at(address, len(want)) == want, 'constant')
            elif 'bytes' in row:
                require(image.ends[address] - address == row['bytes'], 'callee extent')
            total[row['role']] += 1
        for i in (0, len(linked) // 2, len(linked) - 1):
            if not any(f['offset'] <= i < f['offset'] + 4 for f in fields):
                changed = linked[:i] + bytes([linked[i] ^ 1]) + linked[i + 1:]
                require(not compare(body, changed, fields)['relocation_qualified'], 'flipped bit accepted')
                controls['flipped bits refused'] += 1
        for step in (-1, 1):
            require(not compare(body, image.at(start + step, size), fields)['relocation_qualified'], 'shifted start accepted')
            controls['shifted starts refused'] += 1
        for i in range(len(fields)):
            controls['omitted relocations refused'] += not compare(body, linked, fields[:i] + fields[i + 1:])['relocation_qualified']
        total['functions'] += 1
        total['size'] += size
        total['raw'] += r['raw_equal_bytes']
    print('target', SHA)
    print('functions', total['functions'], 'bytes', total['size'], 'distinct bodies', len({r['source_offset'] for r in report['records']}),
          'raw-equal bytes', total['raw'])
    print('operands', {k: total[k] for k in ROLES if total[k]})
    same = collections.Counter(o['same_code'] for r in report['records'] for o in r['operands'] if 'same_code' in o)
    print('compared callees with equal code', same[True], 'with other code', same[False])
    print('controls', dict(controls))


def label(symbol, start):
    "Window label from the compiled symbol."
    name, _, how = EXPECT[start]
    require(name in symbol, "no label for " + symbol)
    return ("revm-precompile 36.0.3 (published source; #115 links the z_forks/revm-precompile fork) %s, blst 0.3.17 backend, "
            "zeroize 1.8.2 drop of blst_scalar (%s; %#x)" % (symbol, how, start))


def windows(report):
    out = []
    for index, r in enumerate(report['records']):
        start = r['start']
        out.append(dict(
            id=f'{PREFIX}{start:x}', component=EXPECT[start][1], dependency='vendored-crates', target='node115', start=start, end=r['end'],
            label=label(r['symbol'], start),
            target_body_sha256=r['target_body_sha256'], source_kind='published-crate rebuild',
            source=dict(path=f'{REL}/bodies.bin', encoding='binary', offset=r['source_offset'], length=r['end'] - start, body_sha256=r['source_body_sha256']),
            boundary_basis='Complete #115 .text FDE; whole STT_FUNC of a rustc 1.95.0 ThinLTO build',
            evidence=f'{REL}/comparison.json', relocations=dict(path=f'{REL}/comparison.json', pointer=['records', index, 'relocations'])))
    return out


def lines(report):
    """JSON text with one record per line."""
    head = json.dumps({k: v for k, v in report.items() if k != 'records'}, separators=(',', ':'))[:-1]
    return head + ',"records":[\n' + ',\n'.join(json.dumps(r, separators=(',', ':')) for r in report['records']) + '\n]}\n'


def register(report):
    """Write the shard and pin the evidence in the registry index."""
    index = ROOT / 'research/byte-windows.json'
    registry = json.loads(index.read_text(encoding="utf-8"))
    shard = SHARD.relative_to(ROOT).as_posix()
    if shard not in registry['shards']:
        registry['shards'].append(shard)
    for name in ('bodies.bin', 'comparison.json'):
        registry['evidence_sha256'][f'{REL}/{name}'] = digest((HERE / name).read_bytes())
    indent = 2 if index.read_text(encoding="utf-8").startswith('{\n') else None
    index.write_text(json.dumps(registry, indent=indent, separators=None if indent else (',', ':')) + '\n', encoding="utf-8")
    SHARD.write_text(json.dumps(dict(schema_version=1, windows=windows(report)), separators=(',', ':')) + '\n', encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build', type=Path)
    parser.add_argument('--reuse', action='store_true', help='search the objects of a finished --build DIR')
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    image = Image((ROOT / 'artifacts/node/115/hl-node').read_bytes())
    if args.build:
        taken = {w['start'] for w in load_registry(ROOT)['windows'] if w['target'] == 'node115' and not w['id'].startswith(PREFIX)}
        objects = build(args.build, args.reuse)
        code, records = record(image, objects, search(image, objects, taken))
        report = dict(schema_version=1, target_sha256=SHA, bodies_sha256=digest(code), toolchain='rustc 1.95.0', records=records)
        text = lines(report)
        if args.write:
            (HERE / 'bodies.bin').write_bytes(code)
            (HERE / 'comparison.json').write_text(text, encoding="utf-8")
            register(report)
        else:
            require((HERE / 'bodies.bin').read_bytes() == code and (HERE / 'comparison.json').read_text(encoding="utf-8") == text, 'rebuild differs')
            print('rebuild equals the stored record')
    replay(image, (HERE / 'bodies.bin').read_bytes(), json.loads((HERE / 'comparison.json').read_text(encoding="utf-8")))


if __name__ == '__main__':
    main()
