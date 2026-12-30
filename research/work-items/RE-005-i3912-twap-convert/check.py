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

RMP = 0x3c4b690
JSON = 0x292b300
# Size, two final RELA offsets, destinations, parent and its two call sites.
CASES = {
    JSON: (361, 137, 346, [0x5ffe06, 0x6440a88, 0x20b9ac0, 0x64e4d00, 0x2e325b0],
           0x2015360, 3653, (0x20157f5, 0x2015983)),
    RMP: (340, 122, 331, [0x7bc409, 0x6476a60, 0x3a39b90, 0x64e4d00, 0x30461f0],
          0x3a2e0c0, 4417, (0x3a2e615, 0x3a2e77b)),
}
KEYS = 'a asset b isBuy s sz r reduceOnly m minutes randomize t'.split()


def cfi(path, addr, size):
    sys.path.insert(0, str(PACKETS / 'RE-005-node115-error-drop-glue'))
    from check import fde_rows
    rows = fde_rows(subprocess.check_output(['readelf', '-wF', path], text=True), 0, size)
    with subprocess.Popen(['readelf', '-wF', R.NODE], stdout=subprocess.PIPE, text=True) as proc:
        block = []
        for line in proc.stdout:
            if f'pc={addr:016x}..{addr + size:016x}' in line or block and block[-1].strip():
                block.append(line)
        require(proc.wait() == 0, 'target readelf')
    target, = fde_rows(''.join(block), addr, addr + size)
    require(rows == [target], 'decoded CFI')
    return target


def collect_one(image, directory, addr, prior):
    size, _, _, dests, *_ = CASES[addr]
    funcs = {}
    for path in sorted(directory.glob('twap.*.o')):
        for n, x, fields in R.read_object(path)[0]:
            funcs[n] = (path, x, fields)
    names = [n for n in funcs if 'twap..Twap$u20$as$u20$serde_core..de..Deserialize' in n]
    require(sorted(len(funcs[n][1]) for n in names) == ([328, 340] if addr == RMP else [361, 366]), 'two monomorphizations')
    name, = [n for n in names if len(funcs[n][1]) == size]
    path, x, fields = funcs[name]
    require(('rmp_serde..decode..Error' if addr == RMP else 'serde_json..error..Error') in fields[-1][1][1], 'error type')
    rows, data = R.records(image, {addr: ((name, x, fields), 'literals')}, prior)
    doc = {}
    doc.update(cfi=cfi(path, addr, size), comparison=R.compare(x, image.body(addr), rows[0]['relocations']),
               target_body_sha256=R.digest(image.body(addr)), destinations=dests,
               helpers=[], controls=[])
    for idx in (2, 4):
        symbol = fields[idx][1][1]
        child = funcs[symbol][1]
        target = image.body(dests[idx])
        doc['helpers'].append(dict(start=dests[idx], symbol=R.short(symbol),
                                   target_size=len(target), source_size=len(child),
                                   target_sha256=R.digest(target), source_sha256=R.digest(child)))
    if addr == JSON:
        (peer, refs), = [(funcs[n][1], funcs[n][2]) for n in names if len(funcs[n][1]) == 366]
        require(R.compare(peer, image.body(0x292b470), [r for r, _ in refs])['relocation_qualified'],
                'existing MessagePack wrapper')
        return rows[0], doc, data
    for addr, length in [(0x3c4b540, 328), (0x292b470, 340)]:
        other, = [funcs[n][1] for n in names if len(funcs[n][1]) == length]
        doc['controls'].append(dict(start=addr, target_size=len(image.body(addr)), source_size=length,
                                    source_sha256=R.digest(other), target_sha256=R.digest(image.body(addr))))
    return rows[0], doc, data


def collect(image, directory):
    first, a, prior = collect_one(image, directory / 'value', JSON, b'')
    second, b, data = collect_one(image, directory, RMP, prior)
    return dict(R.pack([first, second]), comparisons=[a, b]), data


def fields_for(addr):
    _, got, call, *_ = CASES[addr]
    return [(23, 2), (30, 2), (51, 4), (got, 9), (call, 4)]


def negative(image, directory, data):
    addr = RMP
    size, mask = CASES[addr][0], fields_for(addr)
    defaults = [x for p in (directory / 'sink').glob('twap.*.o')
                for name, x, refs in R.read_object(p)[0]
                if 'twap..Twap$u20$as$u20$serde_core..de..Deserialize' in name
                and 'serde_json..error..Error' in refs[-1][1][1]]
    default, = defaults
    require(len(default) == 354, 'default LLVM control')
    print('default JSON', len(default), R.digest(default))
    controls = []
    for path in sorted((directory / 'control').glob('twap.*.o')):
        for name, x, fields in R.read_object(path)[0]:
            if 'twap..Twap$u20$as$u20$serde_core..de..Deserialize' in name and len(x) == size:
                controls.append((x, fields))
    (x, fields), = controls
    rels = [f for f, _ in fields]
    require([(r['offset'], r['kind']) for r in rels] == mask and
            all(r['width'] == 4 and r['addend'] == -4 for r in rels), 'control mask')
    result = R.compare(x, image.body(addr), rels)
    diff = result['non_relocation_difference_offsets']
    require(not result['relocation_qualified'] and len(diff) == 25, 'field order control')
    print('declaration order', R.digest(x), result)
    required = {name: (body, fields) for p in (directory / 'required').glob('twap.*.o')
                for name, body, fields in R.read_object(p)[0]}
    (body, fields), = [(body, fields) for name, (body, fields) in required.items()
                       if 'twap..Twap$u20$as$u20$serde_core..de..Deserialize' in name
                       and len(body) == size]
    visitor = required[fields[2][1][1]][0]
    require(body == data[-size:] and len(visitor) == 6754, 'bool defaults control')
    print('required r and t, same wrapper, visitor', len(visitor), R.digest(visitor))


def check(image, doc, data):
    require(doc['target_sha256'] == R.SHA and len(data) == 701, 'target or size')
    rows = R.unpack(doc)
    require([r['start'] for r in rows] == list(CASES), 'target set')
    print(R.SHA, R.measure(image, rows, data))
    for row, info in zip(rows, doc['comparisons'], strict=True):
        start = row['source_offset']
        check_one(image, info, data[start:start + CASES[row['start']][0]], row)


def check_one(image, doc, data, row):
    addr = row['start']
    size, _, _, dests, caller, length, sites = CASES[addr]
    mask = fields_for(addr)
    target, fields = image.body(addr), row['relocations']
    require(doc['target_body_sha256'] == R.digest(target), 'target body')
    require([(f['offset'], f['kind']) for f in fields] == mask and
            all(f['addend'] == -4 and f['width'] == 4 for f in fields), 'mask')
    require(R.compare(data, target, fields) == doc['comparison'], 'raw comparison')
    print(hex(addr), doc['comparison']['equal_non_relocation_bytes'], 'fixed')
    require(doc['destinations'] == [image.operand(addr, off) for off, _ in mask] == dests, 'edges')
    require(image.pointers[0x64e4d00] == 0x3be4ba0, 'decimal GOT')
    require(row['refers'][:2] == [['bytes', b'TwapWireSerde'.hex()],
            ['strings', [k.encode().hex() for k in KEYS]]], 'field list')
    require(image.ends[caller] == caller + length, 'parent extent')
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    parent = image.body(caller)
    ops = list(md.disasm(parent, caller))
    require(sum(op.size for op in ops) == len(parent), 'parent decode')
    calls = [op.address for op in ops if op.mnemonic == 'call' and
             op.operands[0].type == capstone.CS_OP_IMM and op.operands[0].imm == addr]
    require(tuple(calls) == sites, 'caller sites')
    for site in sites:
        if addr == RMP:
            require(image.at(site + 5, 9) == bytes.fromhex('0fb64424203c090f85'), 'caller tag 9')
        require(image.at(site, 1) == b'\xe8' and image.operand(site, 1) == addr, 'parent edge')
    if addr == RMP:
        require(image.at(addr + 166, 3) == bytes.fromhex('c60309'), 'success tag')
    require([h['start'] for h in doc['helpers']] == [dests[2], dests[4]], 'helper list')
    for h in doc['helpers'] + doc['controls']:
        child = image.body(h['start'])
        require(len(child) == h['target_size'] != h['source_size'] and
                R.digest(child) == h['target_sha256'], 'unmatched extent')
        print(hex(h['start']), 'target', len(child), 'compiled', h['source_size'])
    for off in (0, 50, mask[3][0] - 2, mask[3][0] + 10, mask[4][0] - 1, size - 1):
        broken = bytearray(data)
        broken[off] ^= 1
        require(not R.compare(broken, target, fields)['relocation_qualified'], 'corruption')
    aliases = row['refers'][1][1].copy()
    aliases[-2:] = reversed(aliases[-2:])
    require(not R.refers(image, addr, 30, ('strings', aliases)), 'alias order')
    print('CFI rows', len(doc['cfi']) - 1, 'six corruptions and swapped aliases rejected')


def register(image, doc):
    require(HERE.parent == PACKETS, 'register only from the packet')
    R.REL = HERE.relative_to(ROOT).as_posix()
    R.PREFIX = 'node115-aw-twap-convert-'
    R.CRATE = 'twap..Twap'
    require(R.register(image, R.unpack(doc)) == (2, 701), 'overlap')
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
        negative(image, args.objects, data)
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
