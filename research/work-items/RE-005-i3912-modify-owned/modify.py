"""RE-005 #3912. The owned tagged ModifyAction writer."""
import argparse
import copy
import json
from pathlib import Path
import sys

import capstone as cs

HERE = Path(__file__).resolve().parent
sys.path.insert(0, 'research/work-items/RE-005-i3912-trailing-stop-owned')
import compare as owned
from byte_windows_io import replace_windows

R, require = owned.R, owned.require
START, SIZE = 0x51a58f0, 695
PEER = 0x51a5510


def forecast(im, funcs, fields):
    dis = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    dis.detail = True
    refs, got, direct = set(), set(), set()
    for i in dis.disasm(im.body(PEER), PEER):
        if i.mnemonic == 'lea' and 'rip' in i.op_str:
            refs.add(i.address+i.size+i.disp)
        if i.mnemonic == 'call':
            if i.imm_size == 4:
                direct.add(i.operands[0].imm)
            elif 'rip' in i.op_str:
                got.add(i.address+i.size+i.disp)
    slot, = got
    rela, = [s for s in im.sections if s['name'] == '.rela.dyn']
    pointee, = [v for p, k, v in R.rows(im.at(rela['address'], rela['size'])) if p == slot and k == 8]
    require(pointee == 0x2eabb50 and im.ends[pointee] == pointee+398, 'hex GOT')
    links = []
    for f, (kind, v) in fields:
        require(f['width'] == 4 and f['addend'] == -4, 'field encoding')
        row = dict(f)
        if kind == 'bytes':
            key = bytes.fromhex(v)
            require(f['kind'] == 2 and key in (b'ModifyAction', b'a'), 'literal')
            a, = [s for s in refs if im.at(s, len(key)) == key]
            row.update(key=key.decode())
        elif f['kind'] == 9:
            require(kind == 'symbol' and 'to_hex_raw' in v, 'hex formatter')
            a = slot
            row.update(symbol=R.short(v), pointee=pointee)
        else:
            require(kind == 'symbol' and f['kind'] == 4, 'PLT32')
            _, code, nested = funcs[v]
            masks = [u for u, _ in nested]
            hits = [s for s, e in im.ends.items() if s >= 0x4d00000 and e-s == len(code)
                    and R.compare(code, im.body(s), masks)['relocation_qualified']
                    and all(R.refers(im, s, u['offset'], w) is not False for u, w in nested)]
            a, = hits if len(hits) == 1 else direct.intersection(hits)
            row.update(symbol=R.short(v), candidates=hits, size=len(code),
                       sha256=R.digest(code), nested_masks=masks)
        links.append(dict(row, destination=a))
    return links


def run(im, funcs, negative):
    for base, dst in [(0x4d86d80, START), (0x4d84400, PEER)]:
        require(im.at(base+4505, 1) == b'\xe8' and im.operand(base, 4506) == dst, 'tag 12')
    name, = [n for n, (_, b, _) in funcs.items() if '..ModifyAction$GT$9serialize' in n and len(b) == SIZE]
    path, b, fields = funcs[name]
    require(im.ends[START] == START+SIZE and len(fields) == 14, 'extent or relocation count')
    masks = [u for u, _ in fields]
    if negative:
        diff = R.compare(b, im.body(START), masks)['non_relocation_difference_offsets']
        require(diff and diff[0] == 166, 'derived control')
        print('derived OrderId', len(b), 'different fixed offsets', diff)
        return
    text, = [s for s in im.sections if s['name'] == '.text']
    off = START - text['address'] + text['offset']
    hidden = copy.copy(im)
    hidden.ends = im.ends.copy()
    del hidden.ends[START]

    def predict(fill):
        hidden.data = im.data[:off]+bytes([fill])*SIZE+im.data[off+SIZE:]
        return forecast(hidden, funcs, fields)

    links = predict(0)
    require(links == predict(255), 'redaction')
    target = im.body(START)
    raw = R.compare(b, target, masks)
    def link(rows):
        out = bytearray(b)
        for row in rows:
            p = row['offset']
            require(out[p:p+4] == bytes(4), 'placeholder')
            value = row['destination'] - (START+p) + row['addend']
            out[p:p+4] = value.to_bytes(4, 'little', signed=True)
        return bytes(out)
    placed = link(links)
    require(placed == target and raw['relocation_qualified'], 'linked comparison')
    print(hex(START), raw['raw_equal_bytes'], '->', len(placed))
    for index, row in enumerate(links):
        a = row['destination']
        shifted = links.copy()
        shifted[index] = dict(row, destination=a+8)
        require(link(shifted) != target, 'shift')
        print(row['offset'], hex(a), row.get('key', row.get('symbol')))
    require(not R.compare(bytes([b[0]^1])+b[1:], target, masks)['relocation_qualified'], 'opcode')
    try:
        R.compare(b[:-1], target, masks)
    except ValueError as e:
        require('extent' in str(e), 'bad rejection')
    else:
        raise ValueError('short input accepted')
    owned.M.unwind(im, path, name, START)
    print('00/ff agree. Rejected opcode, short input and all 14 destination shifts.')
    rec = dict(start=START, end=im.ends[START], source_offset=0, source_body_sha256=R.digest(b), placed_sha256=R.digest(placed),
               target_body_sha256=R.digest(target), symbol=R.short(name), basis='literals',
               unlinked_sha256=R.digest(b), comparison=raw, placements=links, relocations=masks)
    return rec, b, placed


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('directory', type=Path)
    for opt in ('build', 'derived', 'write', 'register'):
        parser.add_argument('--'+opt, action='store_true')
    args = parser.parse_args()
    print('RE-005 #3912 node #115', R.SHA)
    if args.build:
        if not args.derived:
            owned.HERE = HERE
        owned.build(args.directory, False)
    image = R.Image(R.NODE.read_bytes())
    result = run(image, owned.extract(args.directory)[0], args.derived)
    if args.derived:
        sys.exit(0)
    rec, b, placed = result
    doc = dict(target_sha256=R.SHA, records=[rec])
    files = {'comparison.json': (json.dumps(doc, separators=(',', ':'), sort_keys=True)+'\n').encode(),
             'bodies.bin': placed, 'unlinked.bin': b}
    for f, data in files.items():
        if args.write:
            (HERE / f).write_bytes(data)
        require((HERE / f).read_bytes() == data, f)
        print(f, R.digest(data))
    if args.register:
        R.REL = HERE.relative_to(R.ROOT).as_posix()
        require(R.register(image, [dict(rec, refers=[])]) == (1, SIZE), 'window taken')
        w, = [w for w in json.loads(R.SHARD.read_text())['windows'] if w['start'] == START]
        w['source']['path'] = R.REL + '/unlinked.bin'
        w['boundary_basis'] = 'Complete #115 .text FDE, tag 12 call and Rust STT_FUNC'
        pins = json.loads((R.ROOT / 'research/byte-windows.json').read_text())['evidence_sha256']
        pins.update({R.REL+'/'+k: R.digest(v) for k, v in files.items()})
        replace_windows(R.ROOT, {w['id']: w}, pins)
