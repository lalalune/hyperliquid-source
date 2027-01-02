"""RE-005 #3912. Predict the owned MessagePack finalizeEvmContract arm using disjoint writers."""
import argparse
import json
import struct
import subprocess
import sys
from pathlib import Path

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'research/work-items/RE-010-alt-action-serializers'))
import rebuild as R

START, END = 0x50d5ce0, 0x50d6191
require = R.require
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True


def cfi(path, start):
    """Read only the matching FDE block. Compare all register rules at relative PCs."""
    key = f'pc={start:016x}..{start + END - START:016x}'
    rows = []
    with subprocess.Popen(['readelf', '-wF', path], stdout=subprocess.PIPE, text=True) as proc:
        found = False
        for line in proc.stdout:
            if key in line:
                require(not rows and 'cie=00000000 ' in line, 'unexpected CIE or duplicate')
                found = True
            elif found and not line.strip():
                found = False
            elif found:
                cols = line.split()
                if cols[0] != 'LOC':
                    cols[0] = hex(int(cols[0], 16) - start)
                rows.append(cols)
        require(proc.wait() == 0 and len(rows) == 17, 'frame rows')
    return rows


def extract(directory):
    deps = directory / R.TRIPLE / 'release/deps'
    binary, = [p for p in sorted(deps.glob('alt_action_harness-*')) if '.' not in p.name]
    funcs = {}
    for p in sorted(deps.glob('*.o')):
        if p.read_bytes()[:4] == b'\x7fELF':
            for n, b, f in R.read_object(p)[0]:
                funcs[n] = b, f
    name, = [n for n, (b, _) in funcs.items() if 'FinalizeEvmContractAction' in n and len(b) == END-START]
    sym, = [line for line in subprocess.check_output(['nm', '-S', binary], text=True).splitlines()
            if line.endswith(' ' + name)]
    va, size, _, _ = sym.split()
    require(int(size, 16) == END-START, 'linked size')
    body, fields = funcs[name]
    helpers = {}
    refs = []
    for field, (kind, value) in fields:
        if kind == 'symbol':
            code, rels = funcs[value]
            value = R.short(value)
            helpers[value] = dict(code=code.hex(), relocations=[k for k, _ in rels])
        refs.append([kind, value])
    return dict(symbol=R.short(name), relocations=[k for k, _ in fields], refers=refs,
                helpers=helpers, cfi=cfi(binary, int(va, 16))), body


def references(image, start):
    for i in MD.disasm(image.body(start), start):
        if i.mnemonic == 'call' and i.operands[0].type == capstone.CS_OP_IMM:
            yield i.address, i.operands[0].imm
        elif 'rip' in i.op_str:
            yield i.address, i.address + i.size + i.disp


def linked(image, family):
    base = HERE.parent / ('RE-002-node115-' + family + '-link')
    data = (base / 'linked-code.bin').read_bytes()
    doc = json.loads((base / 'linked-comparison.json').read_bytes())
    require(doc['target_sha256'] == R.SHA, 'helper image')
    for row in doc['records']:
        addr = int(row['id'].split('-')[-1], 16)
        off = row['offset']
        b = data[off:off + row['length']]
        yield addr, row, b


def propose(image, obj, code):
    # None of the measured instructions or operands are available here.
    require(len(code) == END-START and image.ends[START] == END, 'boundary')
    calls = dict(references(image, 0x50d5150))
    lengths = dict(references(image, 0x50c7b10))
    keys = dict(references(image, 0x50d66c0))
    bound = {}
    proof = {}
    for family in ('rmp-encode', 'sort-reverse', 'rmp-serializer'):
        for addr, row, b in linked(image, family):
            sym = R.short(row.get('symbol', row.get('source_symbol')))
            if sym not in obj['helpers']:
                continue
            if family == 'rmp-serializer':
                if len(b) != 134 or [f['destination'] for f in row['fields']] != [
                        bound['_ZN3rmp6encode3str9write_str'], bound['_ZN3rmp6encode4uint10write_uint']]:
                    continue
                sites = [row['proof']['caller_site']]
                require(START > sites[0] or sites[0] >= END, 'self reference')
                require(image.at(sites[0], 1) == b'\xe8' and image.operand(sites[0], 1) == addr, 'field witness')
            else:
                peers = lengths if sym.endswith(('write_map_len', 'write_array_len')) else calls
                sites = [p for p, d in peers.items() if d == addr]
                if not sites:
                    continue
            require(R.digest(b) == row['sha256'] and b == image.body(addr), 'linked helper')
            bound[sym] = min(addr, bound.get(sym, addr), key=lambda a: (abs(a-START), a))
            proof.setdefault(sym, []).append(dict(address=addr, witness=sites, id=row['id'],
                                                   length=len(b), sha256=row['sha256']))
    require(len(bound) == len(obj['helpers']) == 6, 'missing helper')
    for sym, addr in bound.items():
        helper = obj['helpers'][sym]
        b = bytes.fromhex(helper['code'])
        target = image.body(addr)
        same = len(b) == len(target) and R.compare(b, target, helper['relocations'])['relocation_qualified']
        require(same or sym.endswith(('write_str', 'write_uint')), 'unexpected helper difference')
    out = bytearray(code)
    placements = []
    for field, (kind, value) in zip(obj['relocations'], obj['refers'], strict=True):
        off = field['offset']
        require(field == dict(offset=off, width=4, addend=-4, kind=4 if kind == 'symbol' else 2),
                'invalid relocation')
        require(out[off:off+4] == bytes(4), 'nonzero relocation')
        if kind == 'symbol':
            dest = bound[value]
        else:
            require(kind == 'bytes', 'unexpected data')
            literal = bytes.fromhex(value)
            dest, = {d for d in keys.values() if image.at(d, len(literal)) == literal}
        struct.pack_into('<i', out, off, dest - (START + off + 4))
        placements.append(dict(offset=off, destination=dest))
    require(len(placements) == 21, 'operand count')
    return bytes(out), placements, proof


def replay(image, obj, code):
    require(obj['cfi'] == cfi(R.NODE, START), 'unwind')
    require(image.ends[0x4d86d80] == 0x4d896f6 and
            (0x4d878d3, START) in list(references(image, 0x4d86d80)) and
            (0x4d878b1, 0x9164c7) in list(references(image, 0x4d86d80)) and
            image.at(0x9164c7, 19) == b'finalizeEvmContract', 'Action arm')
    original = image.data
    target = image.body(START)
    sec, = [s for s in image.sections if s['name'] == '.text']
    pos = sec['offset'] + START - sec['address']
    trials = []
    try:
        for pad in (0, 255):
            image.data = original[:pos] + bytes([pad])*len(target) + original[pos+len(target):]
            trials.append(propose(image, obj, code))
    finally:
        image.data = original
    placed, sites, proof = trials[0]
    require(trials[0] == trials[1] and placed == target, 'placement mismatch')
    sibling = 0x46d6620
    require(image.ends[sibling] - sibling == len(code) and
            R.compare(code, image.body(sibling), obj['relocations'])['relocation_qualified'],
            'different sibling body')
    changes = [(p['offset'], image.operand(sibling, p['offset']), p['destination'])
               for p in sites if image.operand(sibling, p['offset']) != p['destination']]
    require(len(changes) == 20, 'unexpected sibling differences')
    for p, (kind, value) in zip(sites, obj['refers'], strict=True):
        old = image.operand(sibling, p['offset'])
        new = p['destination']
        if kind == 'bytes':
            literal = bytes.fromhex(value)
            require(image.at(old, len(literal)) == literal, 'changed sibling literal')
        elif value.endswith('write_str'):
            require((old, new) == (0x41c6610, 0x57cf5d0) and
                    len(image.body(old)) == 532 and len(image.body(new)) == 650, 'string')
        elif value.endswith('serialize_field'):
            rels = obj['helpers'][value]['relocations']
            require((old, new) == (0x4126980, 0x526eb20) and
                    R.compare(image.body(old), image.body(new), rels)['relocation_qualified'],
                    'field writer')
            for a, expected in [(old, [0x41c6610, 0x3d51450]), (new, [0x57cf5d0, 0x57cfd20])]:
                require([image.operand(a, r['offset']) for r in rels] == expected, 'nested calls')
    print('20 changed VAs vs 0x46d6620', [tuple(map(hex, c)) for c in changes])
    print('write_str 532 -> 650 directly and through serialize_field, literals equal')
    stats = R.compare(code, target, obj['relocations'])
    require(stats['relocation_qualified'], 'unaligned code')
    for site in sites:
        wrong = bytearray(placed)
        wrong[site['offset']] ^= 8
        require(bytes(wrong) != target, 'corrupt displacement')
    field, = [s for s in proof if s.endswith('serialize_field')]
    alternatives = [w['address'] for w in proof[field]]
    require(len(alternatives) == 3, 'field choices')
    offset, = [site['offset'] for site in sites if site['destination'] in alternatives]
    for addr in alternatives:
        wrong = bytearray(placed)
        struct.pack_into('<i', wrong, offset, addr - START - offset - 4)
        require((wrong == target) == (addr == min(alternatives)), 'wrong field choice')
    print('both alternative field addresses rejected')
    for idx in (0, len(code)-1):
        corrupt = bytearray(code)
        corrupt[idx] ^= 1
        require(not R.compare(corrupt, target, obj['relocations'])['relocation_qualified'], 'bad endpoint')
    try:
        propose(image, obj, code[:-1])
    except ValueError as e:
        require(str(e) == 'boundary', 'control')
    else:
        raise ValueError('accepted short input')
    print(R.SHA, hex(START), hex(END), 'object raw', stats['raw_equal_bytes'],
          'non-relocation equal', stats['equal_non_relocation_bytes'], 'placed', len(placed))
    print('CFI 16 rows equal. Fill 00/ff stable. Rejected 21 shifted fields, two flipped endpoints and truncation.')
    return dict(target_sha256=R.SHA, compiler=obj, object_sha256=R.digest(code),
                comparison=stats, helpers=proof, placements=sites,
                records=[dict(start=START, end=END, sha256=R.digest(placed))]), placed


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--builds', nargs=2, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    image = R.Image(R.NODE.read_bytes())
    report = HERE / 'census.json'
    if args.builds:
        left, right = map(extract, args.builds)
        require(left == right and args.builds[0].resolve() != args.builds[1].resolve(), 'build pair')
        obj, code = left
        print('two builds: identical object body, operands, helper records, CFI')
    else:
        require(not args.write, 'regeneration needs fresh builds')
        obj = json.loads(report.read_text())['compiler']
        code = (HERE / 'object.bin').read_bytes()
    doc, placed = replay(image, obj, code)
    for name, witnesses in doc['helpers'].items():
        print(name, 'build', len(bytes.fromhex(obj['helpers'][name]['code'])),
              'eligible', [(hex(w['address']), w['length']) for w in witnesses])
    outputs = {report: (json.dumps(doc, indent=2, sort_keys=True) + '\n').encode(),
               HERE / 'bodies.bin': placed, HERE / 'object.bin': code}
    for path, blob in outputs.items():
        if args.write:
            path.write_bytes(blob)
        require(path.read_bytes() == blob, str(path))


if __name__ == '__main__':
    main()
