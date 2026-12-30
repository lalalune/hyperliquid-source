"""Independent linked constructors; never place node operands or register duplicates."""
import argparse
import importlib.util
import json
from pathlib import Path
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location('vectors', HERE.parent / 'RE-009-i3910-a-snapshot-vectors/verify.py')
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)
CASES = json.loads((HERE / 'cases.json').read_text())


def _strict_object_pairs_219_0004(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def verify(target, row, source):
    start = row['start']
    case = next(c for c in CASES if c['start'] == start)
    for table in case['tables']:
        v.check(target.got[table + 32] == start, 'constructor table binding')
    v.check(target.frames[start]['end'] == row['end'] == start + len(source), 'extent')
    v.check(v.sha(source) == row['source_sha256'], 'source digest')
    body = target.read('.text', start, len(source))
    result = v.compare(source, body, row['relocations'])
    v.check(result['relocation_qualified'], 'difference outside relocations')
    for r in row['relocations']:
        slot = v.rel32(body, start, r['offset'])
        v.check(slot == r['target_slot'], 'target slot')
        v.check(target.got[slot] == r['target_destination'], 'target callee')
        v.check(v.rel32(source, row['source_va'], r['offset']) == r['source_slot'], 'source slot')
    return result


def extract(target, binary):
    image = v.Image(binary)
    symbols = [image.symbol(i) for i in range(image.sections['.symtab']['size'] // 24)]
    rows, excerpts = [], bytearray()
    for case in CASES:
        start, count = case['start'], case['count']
        suffix = 'children_' + str(count) + '17h'
        candidates = [s for s in symbols if suffix in s[0] and s[3] == 2]
        v.check(len(candidates) == 1, 'unique constructor')
        symbol, va, size, _ = candidates[0]
        source = image.read('.text', va, size)
        fields = []
        for site, info, addend in image.relas('.rela.text'):
            if not va <= site < va + size:
                continue
            name, callee, _, _ = image.symbol(info >> 32)
            if name == '_rjem_malloc':
                slot, destination = 0x64df480, 0x6355830
            else:
                v.check('raw_vec12handle_error' in name, 'unexpected callee: ' + name)
                slot, destination = 0x64df498, 0x141e264
            v.check(info & 0xffffffff == 9 and addend == -4, 'relocation kind')
            offset = site - va
            source_slot = v.rel32(source, va, offset)
            v.check(image.got[source_slot] == callee, 'linked symbol binding')
            fields.append(dict(offset=offset, size=4, type=9, addend=-4, name=name,
                               source_slot=source_slot, source_destination=callee,
                               target_slot=slot, target_destination=destination))
        v.check(len(fields) == 2, 'two calls')
        v.check(image.frames[va]['end'] == va + size, 'source FDE')
        row = dict(start=start, end=target.frames[start]['end'], children=count,
                   symbol=symbol, source_va=va, source_offset=len(excerpts),
                   source_sha256=v.sha(source), relocations=fields, credited=False)
        row['comparison'] = verify(target, row, source)
        row['target_sha256'] = v.sha(target.read('.text', start, size))
        rows.append(row)
        excerpts.extend(source)
    return rows, bytes(excerpts)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--generate', action='store_true')
    ap.add_argument('--build', action='store_true')
    args = ap.parse_args()
    target = v.Image(ROOT / 'artifacts/node/115/hl-node', target=True)
    if args.build:
        out = ROOT / 'work/storage-a/build'
        subprocess.run(['cargo', '+1.95.0', 'rustc', '--offline', '--locked', '--release',
                        '--manifest-path', str(HERE / 'Cargo.toml'), '--target-dir', str(out),
                        '--', '-C', 'link-arg=-Wl,--emit-relocs'], check=True, cwd=ROOT)
        rows, data = extract(target, out / 'release/snapshot-child-census')
        print('live independently linked comparison:', [(hex(r['start']), r['end']-r['start'], r['comparison']) for r in rows])
        if args.generate:
            (HERE / 'rebuilt.hex').write_text(data.hex() + '\n')
            (HERE / 'records.json').write_text(json.dumps(dict(target_sha256=v.SHA, rows=rows), indent=2) + '\n')
    records = json.loads((HERE / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_219_0004)
    v.check(records['target_sha256'] == v.SHA, 'target identity')
    data = bytes.fromhex((HERE / 'rebuilt.hex').read_text())
    for row in records['rows']:
        offset, size = row['source_offset'], row['end']-row['start']
        print(hex(row['start']), verify(target, row, data[offset:offset+size]))
    print('No new byte credit; comparison and table bindings only.')

if __name__ == '__main__':
    main()
