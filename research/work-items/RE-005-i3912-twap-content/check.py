"""RE-005 #3912. Run from repository root. No executable is linked or run by this probe."""
import argparse
import json
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd().resolve()
PACKETS = ROOT / 'research/work-items'
sys.path.insert(0, str(PACKETS / 'RE-010-alt-action-deserializers'))
import rebuild as R
from byte_windows_io import replace_windows
from byte_progress import require

START = 0x292b470
SIZE = 366
SITES = (0x20ef4b5, 0x20ef61b)
FIELDS = [(23, 2), (30, 2), (51, 4), (142, 9), (357, 4)]
DESTS = [0x5ffe06, 0x6440a88, 0x2037380, 0x64e4d00, 0x18bdbb0]
KEYS = 'a asset b isBuy s sz r reduceOnly m minutes randomize t'.split()


def cfi(path):
    sys.path.insert(0, str(PACKETS / 'RE-005-node115-error-drop-glue'))
    from check import fde_rows
    rows = fde_rows(subprocess.check_output(['readelf', '-wF', path], text=True), 0, SIZE)
    with subprocess.Popen(['readelf', '-wF', R.NODE], stdout=subprocess.PIPE, text=True) as proc:
        block = []
        for line in proc.stdout:
            if f'pc={START:016x}..{START + SIZE:016x}' in line or block and block[-1].strip():
                block.append(line)
        require(proc.wait() == 0, 'target readelf')
    target, = fde_rows(''.join(block), START, START + SIZE)
    require(rows == [target], 'decoded CFI')
    return target


def collect(image, directory):
    funcs = {}
    for path in sorted(directory.glob('twap.*.o')):
        for n, x, fields in R.read_object(path)[0]:
            funcs[n] = (path, x, fields)
    names = [n for n in funcs if 'twap..Twap$u20$as$u20$serde_core..de..Deserialize' in n]
    require(sorted(len(funcs[n][1]) for n in names) == [354, 366], 'two monomorphizations')
    name, = [n for n in names if len(funcs[n][1]) == SIZE]
    path, x, fields = funcs[name]
    require('rmp_serde..decode..Error' in fields[-1][1][1], 'error type')
    rows, data = R.records(image, {START: ((name, x, fields), 'literals')}, b'')
    doc = R.pack(rows)
    doc.update(cfi=cfi(path), comparison=R.compare(x, image.body(START), rows[0]['relocations']),
               target_body_sha256=R.digest(image.body(START)), destinations=DESTS,
               helpers=[], controls=[])
    for idx in (2, 4):
        symbol = fields[idx][1][1]
        child = funcs[symbol][1]
        target = image.body(DESTS[idx])
        doc['helpers'].append(dict(start=DESTS[idx], symbol=R.short(symbol),
                                   target_size=len(target), source_size=len(child),
                                   target_sha256=R.digest(target), source_sha256=R.digest(child)))
    for addr, length in [(0x292b300, 354), (0x3c4b540, 354), (0x3c4b690, 366)]:
        other, = [funcs[n][1] for n in names if len(funcs[n][1]) == length]
        doc['controls'].append(dict(start=addr, target_size=len(image.body(addr)), source_size=length,
                                    source_sha256=R.digest(other), target_sha256=R.digest(image.body(addr))))
    return doc, data


def negative(image, directory):
    expected = {361: (0x292b300, 226, 312), 366: (START, 234, 320)}
    seen = set()
    for path in sorted((directory / 'thin').glob('twap.*.o')):
        for name, x, fields in R.read_object(path)[0]:
            if 'twap..Twap$u20$as$u20$serde_core..de..Deserialize' not in name:
                continue
            addr, first, last = expected[len(x)]
            require(addr not in seen, 'duplicate control')
            seen.add(addr)
            rels = [f for f, _ in fields]
            require([(f['offset'], f['kind']) for f in rels] == (FIELDS if addr == START else
                    [(23, 2), (30, 2), (51, 4), (137, 9), (346, 4)]) and
                    all(f['addend'] == -4 and f['width'] == 4 for f in rels), 'control mask')
            result = R.compare(x, image.body(addr), rels)
            diff = result['non_relocation_difference_offsets']
            require(not result['relocation_qualified'] and
                    (len(diff), min(diff), max(diff)) == (82, first, last), 'ThinLTO control')
            print('ThinLTO', hex(addr), R.digest(x), result)
    require(len(seen) == 2, 'missing ThinLTO controls')


def check(image, doc, data):
    require(doc['target_sha256'] == R.SHA and len(data) == SIZE, 'target or size')
    row, = R.unpack(doc)
    target, fields = image.body(START), row['relocations']
    require(row['start'] == START and doc['target_body_sha256'] == R.digest(target), 'target body')
    require([(f['offset'], f['kind']) for f in fields] == FIELDS and
            all(f['addend'] == -4 and f['width'] == 4 for f in fields), 'mask')
    require(R.compare(data, target, fields) == doc['comparison'], 'raw comparison')
    print(R.SHA, hex(START), R.measure(image, [row], data))
    require(doc['destinations'] == [image.operand(START, off) for off, _ in FIELDS] == DESTS, 'edges')
    require(image.pointers[0x64e4d00] == 0x3be4ba0, 'decimal GOT')
    require(row['refers'][:2] == [['bytes', b'TwapWireSerde'.hex()],
            ['strings', [k.encode().hex() for k in KEYS]]], 'field list')
    require(image.ends[0x20eef60] == 0x20eef60 + 4417, 'parent extent')
    for site in SITES:
        require(image.at(site, 1) == b'\xe8' and image.operand(site, 1) == START, 'parent edge')
    for h in doc['helpers'] + doc['controls']:
        child = image.body(h['start'])
        require(len(child) == h['target_size'] != h['source_size'] and
                R.digest(child) == h['target_sha256'], 'unmatched extent')
        print(hex(h['start']), 'target', len(child), 'compiled', h['source_size'])
    for off in (0, 50, 140, 152, 356, 365):
        broken = bytearray(data)
        broken[off] ^= 1
        require(not R.compare(broken, target, fields)['relocation_qualified'], 'corruption')
    aliases = row['refers'][1][1].copy()
    aliases[-2:] = reversed(aliases[-2:])
    require(not R.refers(image, START, 30, ('strings', aliases)), 'alias order')
    print('CFI rows', len(doc['cfi']) - 1, 'six corruptions and swapped aliases rejected')


def register(image, doc):
    require(HERE.parent == PACKETS, 'register only from the packet')
    R.REL = HERE.relative_to(ROOT).as_posix()
    R.PREFIX = 'node115-aw-twap-content-'
    R.CRATE = 'twap..Twap'
    require(R.register(image, R.unpack(doc)) == (1, SIZE), 'overlap')
    pins = json.loads((ROOT / 'research/byte-windows.json').read_text(encoding="utf-8"))['evidence_sha256']
    for f in ('comparison.json', 'bodies.bin'):
        pins[R.REL + '/' + f] = R.digest((HERE / f).read_bytes())
    replace_windows(ROOT, {}, pins)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--objects', type=Path)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    image = R.Image(R.NODE.read_bytes())
    meta, bodies = HERE / 'comparison.json', HERE / 'bodies.bin'
    if args.objects:
        doc, data = collect(image, args.objects)
        check(image, doc, data)
        negative(image, args.objects)
        if args.write:
            meta.write_text(json.dumps(doc, indent=2) + '\n', encoding="utf-8")
            bodies.write_bytes(data)
        require(doc == json.loads(meta.read_text(encoding="utf-8")) and data == bodies.read_bytes(), 'rebuild')
        print('object replay equal')
    else:
        doc = json.loads(meta.read_text(encoding="utf-8"))
        check(image, doc, bodies.read_bytes())
    if args.register:
        register(image, doc)
