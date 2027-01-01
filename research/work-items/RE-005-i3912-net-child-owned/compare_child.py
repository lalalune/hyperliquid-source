"""Place the owned tag 13 serializer from the LiquidateAction build."""
import argparse
import copy
import json
from pathlib import Path
import sys

sys.path.insert(0, 'research/work-items/RE-005-i3912-liquidate-rmp')
import liquidate as l

R, require = l.R, l.require
HERE = Path(__file__).resolve().parent
START, SIZE = 0x53cdc20, 596


def predict(im, fields, funcs, fill):
    hidden = copy.copy(im)
    hidden.ends = im.ends.copy()
    del hidden.ends[START]
    sec, = [s for s in im.sections if s['name'] == '.text']
    pos = START - sec['address'] + sec['offset']
    hidden.data = im.data[:pos] + bytes([fill])*SIZE + im.data[pos+SIZE:]
    im = hidden

    def ins(a):
        return l.DIS.disasm(im.body(a), a)

    def calls(a):
        return {i.operands[0].imm for i in ins(a) if i.mnemonic == 'call' and i.imm_size == 4}

    literals = {i.address+i.size+i.disp for i in ins(0x53cde80)
                if i.mnemonic == 'lea' and 'rip' in i.op_str}
    common = calls(0x53036f0) & calls(0x4e0e590)
    tree, = [a for a in calls(0x4e0e590) if a in im.ends and len(im.body(a)) == 701
             and {0x5138730, 0x57cf5d0, 0x57cee80} <= calls(a)]
    assets, = [a for a in calls(0x53036f0) if b'_ExtStru' in im.body(a)
               and {0x513b420, 0x57cfd20, 0x57cee80} <= calls(a)]
    links = []
    for f, (kind, v) in fields:
        row = dict(f)
        require(f['width'] == 4 and f['addend'] == -4, 'relocation shape')
        if kind == 'bytes':
            require(f['kind'] == 2 and v, 'PC32')
            key = bytes.fromhex(v)
            dst, = [a for a in literals if im.at(a, len(key)) == key]
            row.update(literal=key.decode())
        else:
            require(f['kind'] == 4 and kind == 'symbol', 'PLT32')
            _, body, rel = funcs[v]
            sym = R.short(v)
            masks = [x for x, _ in rel]
            if sym.endswith('11collect_seq'):
                dst = tree
            elif sym.endswith('24serialize_newtype_struct'):
                dst = assets
            else:
                require(sym.endswith(('9write_str', '21do_reserve_and_handle')), 'symbol')
                dst, = [a for a in common if len(im.body(a)) == len(body) and
                        R.compare(body, im.body(a), masks)['relocation_qualified']]
            target = im.body(dst)
            match = len(body) == len(target) and R.compare(body, target, masks)['relocation_qualified']
            row.update(symbol=sym, source_length=len(body), source_sha256=R.digest(body),
                       masks=masks, target_length=len(target), target_sha256=R.digest(target),
                       fixed_match=match)
        links.append(dict(row, destination=dst))
    return links


def run(args):
    im = R.Image(R.NODE.read_bytes())
    print('RE-005 #3912 node #115', R.SHA)
    funcs, shared = l.extract(args.directory)
    variants = {len(b): n for n, (_, b, _) in funcs.items()
                if 'net_child_vault_positions..NetChildVaultPositionsAction$GT$9serialize17h' in n}
    print('writer sizes', sorted(variants))
    if args.control:
        require(580 in variants and SIZE not in variants, 'inline control')
        return
    name = variants[SIZE]
    obj, body, original = funcs[name]
    fields = [(f, shared.get(w[1], w) if w[0] == 'symbol' and f['kind'] == 2 else w)
              for f, w in original]
    require(im.at(0x4d8880d, 1) == b'\xe8' and im.operand(0x4d86d80, 6798) == START, 'tag 13')
    target = im.body(START)
    require(len(target) == SIZE and len(fields) == 11, 'extent or fields')
    links = predict(im, fields, funcs, 0)
    require(links == predict(im, fields, funcs, 255), 'redaction')
    masks = [f for f, _ in fields]
    raw = R.compare(body, target, masks)
    require(raw['relocation_qualified'], 'fixed bytes')

    def place(shift=None):
        out = bytearray(body)
        for r in links:
            i = r['offset']
            require(out[i:i+4] == bytes(4), 'placeholder')
            delta = r['destination'] - START - i - 4 + (8 if i == shift else 0)
            out[i:i+4] = delta.to_bytes(4, 'little', signed=True)
        return bytes(out)

    placed = place()
    require(placed == target, 'linked')
    for r in links:
        require(place(r['offset']) != target, 'shift')
        print(r['offset'], hex(r['destination']), r.get('literal') or r['symbol'],
              r.get('source_length', '-'), r.get('target_length', '-'), r.get('fixed_match', '-'))
    require(not R.compare(bytes([body[0]^1])+body[1:], target, masks)['relocation_qualified'], 'flip')
    try:
        R.compare(body[:-1], target, masks)
    except ValueError as e:
        require('extent' in str(e), 'wrong error')
    else:
        raise ValueError('short body')
    print(hex(START), 'unlinked', raw['raw_equal_bytes'], 'placed', len(placed))
    print('00/ff predictions agree. Rejected opcode flip, truncation and 11 shifts.')
    l.owned.M.unwind(im, obj, name, START)
    rec = dict(start=START, end=START+SIZE, source_offset=0, source_body_sha256=R.digest(body), placed_sha256=R.digest(placed),
               target_body_sha256=R.digest(target), symbol=R.short(name), basis='literals',
               unlinked_sha256=R.digest(body), comparison=raw, placements=links, relocations=masks)
    doc = dict(target_sha256=R.SHA, records=[rec])
    files = {'comparison.json': (json.dumps(doc, indent=1, sort_keys=True)+'\n').encode(),
             'bodies.bin': placed, 'unlinked.bin': body}
    for f, data in files.items():
        if args.write:
            (HERE / f).write_bytes(data)
        require((HERE / f).read_bytes() == data, f)
        print(f, R.digest(data))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('directory', type=Path)
    for option in ('write', 'control'):
        parser.add_argument('--'+option, action='store_true')
    run(parser.parse_args())
