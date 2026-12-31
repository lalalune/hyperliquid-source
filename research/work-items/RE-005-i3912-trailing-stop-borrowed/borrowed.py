"""Static test for the second tag 89 writer in #115."""
import argparse
import copy
import json
from pathlib import Path
import struct
import sys

import capstone as cs

HERE = Path(__file__).resolve().parent
sys.path.insert(0, 'research/work-items/RE-005-i3912-trailing-stop-owned')
import compare as owned

R, require = owned.R, owned.require
START, SIZE = 0x51a1580, 998
WITNESS = 0x51a2f70


def predict(image, funcs, fields):
    dis = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    dis.detail = True
    refs, calls = set(), set()
    for s in (WITNESS, 0x51a1970, 0x5196bc0):
        for i in dis.disasm(image.body(s), s):
            if i.mnemonic == 'lea' and 'rip' in i.op_str and i.disp_size == 4:
                refs.add(i.address + i.size + i.disp)
            if s == WITNESS and i.mnemonic == 'call' and i.imm_size == 4:
                calls.add(i.operands[0].imm)
    # The sibling harness has different rmp implementations. Use the published
    # dependency registrations intersected with a separate caller for those.
    windows = []
    for shard in ('01', '05'):
        dep = json.loads(Path(f'research/byte-windows/dep-vendored-crates-{shard}.json').read_text())
        windows.extend(w for w in dep['windows'] if w['start'] in calls)
    results = []
    for f, (kind, value) in fields:
        require(f['addend'] == -4 and f['width'] == 4, 'field')
        row = dict(offset=f['offset'])
        if kind == 'bytes':
            require(f['kind'] == 2, 'PC32')
            key = bytes.fromhex(value)
            a, = [x for x in refs if image.at(x, len(key)) == key]
            row.update(literal=key.decode())
        else:
            require(kind == 'symbol' and f['kind'] == 4, 'PLT32')
            _, body, rel = funcs[value]
            symbol = R.short(value)
            masks = [u for u, _ in rel]
            if symbol.startswith('_ZN3rmp6encode'):
                w, = [w for w in windows if symbol+'17h' in w['label']]
                a = w['start']
                require(w['end'] == image.ends[a] and
                        w['target_body_sha256'] == R.digest(image.body(a)), 'dependency')
                row.update(witness=WITNESS, dependency=w['id'])
            else:
                hits = [s for s, e in image.ends.items() if s >= 0x4d00000 and e-s == len(body)
                        and R.compare(body, image.body(s), masks)['relocation_qualified']
                        and all(R.refers(image, s, u['offset'], w) is not False for u, w in rel)]
                if 'serialize_newtype_variant' in symbol:
                    a, twin = sorted(hits)
                    # Both twins have the same code and outgoing destinations.
                    # Test the lower address as a placement hypothesis.
                    out = lambda addr: [image.operand(addr, f['offset']) for f in masks]
                    require(out(a) == out(twin), 'different callees')
                    row.update(alternate=twin, outgoing=out(a))
                else:
                    a, = hits if len(hits) == 1 else calls.intersection(hits)
                row.update(candidates=hits)
            target = image.body(a)
            eq = len(target) == len(body) and R.compare(body, target, masks)['relocation_qualified']
            row.update(symbol=symbol, length=len(body), target_length=len(target),
                       helper_matches=eq, sha256=R.digest(body), relocations=masks)
        row.update(destination=a)
        results.append(row)
    return results


def run(image, funcs, names):
    require(image.at(0x4d86d68, 1) == b'\xe8' and image.operand(0x4d86d68, 1) == START, 'tag 89')
    name, = [n for n in names if len(funcs[n][1]) == SIZE]
    obj, body, fields = funcs[name]
    require(image.ends[START] == START+SIZE and len(fields) == 27, 'extent or fields')
    section, = [s for s in image.sections if s['name'] == '.text']
    pos = START - section['address'] + section['offset']
    hidden = copy.copy(image)
    hidden.ends = image.ends.copy()
    del hidden.ends[START]
    def forecast(fill):
        hidden.data = image.data[:pos] + bytes([fill])*SIZE + image.data[pos+SIZE:]
        return predict(hidden, funcs, fields)
    links = forecast(0)
    require(links == forecast(255), 'redaction')
    placed = bytearray(body)
    for row in links:
        i = row['offset']
        require(placed[i:i+4] == bytes(4), 'nonzero input')
        struct.pack_into('<i', placed, i, row['destination']-START-i-4)
    target = image.body(START)
    require(placed == target, 'linked')
    twin_fields = [r for r in links if 'alternate' in r]
    require(len(twin_fields) == 2, 'expected two variant sites')
    for row in twin_fields:
        i = row['offset']
        twin = struct.pack('<i', row['alternate']-START-i-4)
        require(twin != target[i:i+4], 'alternate variant destination')
    print('higher twin rejected at', [r['offset'] for r in twin_fields])
    masks = [u for u, _ in fields]
    raw = R.compare(body, target, masks)
    print(hex(START), 'unlinked', raw['raw_equal_bytes'], 'linked', len(placed), 'fields', len(links))
    for a in sorted({r['destination'] for r in links if 'symbol' in r}):
        row = next(r for r in links if r['destination'] == a)
        print(hex(a), row['length'], row['target_length'], row['helper_matches'], row['symbol'])
    for row in links:
        i = row['offset']
        bad = placed.copy()
        struct.pack_into('<i', bad, i, row['destination']+8-START-i-4)
        require(bad != target, 'shift')
    require(not R.compare(bytes([body[0]^1])+body[1:], target, masks)['relocation_qualified'], 'opcode')
    try:
        R.compare(body[:-1], target, masks)
    except ValueError as err:
        require('extent' in str(err), 'unexpected failure')
    else:
        raise ValueError('short candidate')
    owned.M.unwind(image, obj, name, START)
    print('rejected opcode, short extent, 27 shifted destinations. 00/ff predictions agree')
    rec = dict(start=START, end=START+SIZE, source_offset=0, source_body_sha256=R.digest(body), placed_sha256=R.digest(placed),
               target_body_sha256=R.digest(target), symbol=R.short(name), basis='literals',
               unlinked_sha256=R.digest(body), comparison=raw,
               placements=links, relocations=masks)
    return rec, body, placed


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('directory', type=Path)
    for option in ('build', 'write'):
        parser.add_argument('--'+option, action='store_true')
    args = parser.parse_args()
    print('RE-005 #3912 #115', R.SHA)
    if args.build:
        owned.HARNESS = Path('research/work-items/RE-010-alt-action-serializers/harness')
        owned.build(args.directory, False)
    rec, body, linked = run(R.Image(R.NODE.read_bytes()), *owned.extract(args.directory))
    doc = dict(target_sha256=R.SHA, records=[rec])
    for f, data in [('comparison.json', (json.dumps(doc, indent=1, sort_keys=True)+'\n').encode()),
                    ('unlinked.bin', body), ('bodies.bin', linked)]:
        if args.write:
            (HERE / f).write_bytes(data)
        require((HERE / f).read_bytes() == data, f)
        print(f, R.digest(data))
