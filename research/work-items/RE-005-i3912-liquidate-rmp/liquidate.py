"""Static comparison of the two upper tag 10 MessagePack specializations."""
import argparse
import copy
import json
from pathlib import Path
import sys

import capstone as cs

from build import build
sys.path.insert(0, 'research/work-items/RE-005-i3912-trailing-stop-owned')
import compare as owned
from byte_windows_io import replace_windows

HERE = Path(__file__).resolve().parent
R, require = owned.R, owned.require
TARGETS = {0x51a6310: (820, 0x4d84400, 0x51a2f70),
           0x51a6ad0: (1478, 0x4d86d80, 0x51a1970)}
DIS = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
DIS.detail = True


def extract(directory):
    funcs, data = {}, {}
    for p in sorted((directory / R.TRIPLE / 'release/deps').glob('shared-*.o')):
        if p.read_bytes()[:4] == b'\x7fELF':
            rows, shared = R.read_object(p)
            data.update(shared)
            for name, body, fields in rows:
                funcs[name] = (p, body, fields)
    return funcs, data


def predict(im, funcs, shared, targets, fill):
    hidden = copy.copy(im)
    hidden.ends = im.ends.copy()
    buf = bytearray(im.data)
    text, = [s for s in im.sections if s['name'] == '.text']
    for start, (size, _, _) in TARGETS.items():
        off = start - text['address'] + text['offset']
        buf[off:off+size] = bytes([fill])*size
        del hidden.ends[start]
    hidden.data = bytes(buf)
    im = hidden

    def ins(s):
        return DIS.disasm(im.body(s), s)

    def calls(s):
        return [i.operands[0].imm for i in ins(s) if i.mnemonic == 'call' and i.imm_size == 4]

    pool = {i.address+i.size+i.disp for s in (0x51a6650, 0x51a70a0, 0x5194630)
            for i in ins(s) if i.mnemonic == 'lea' and 'rip' in i.op_str}
    deps = []
    for shard in ('deps-wave-3929', 'dep-vendored-crates-05'):
        deps.extend(json.loads(Path(f'research/byte-windows/{shard}.json').read_text())['windows'])

    def registered(w):
        s = w['start']
        require(w['end'] == im.ends[s] and R.digest(im.body(s)) == w['target_body_sha256'], 'dependency')
        return s

    def resolve(name, witness):
        _, code, inner = funcs[name]
        masks = [f for f, _ in inner]
        hits = [s for s, e in im.ends.items() if s >= 0x4d00000 and e-s == len(code)
                and R.compare(code, im.body(s), masks)['relocation_qualified']
                and all(R.refers(im, s, f['offset'], item) is not False for f, item in inner)]
        sym = R.short(name)
        group = calls(witness)
        row = dict(symbol=sym, length=len(code), sha256=R.digest(code), masks=masks, candidates=hits)
        if len(hits) == 1:
            a, = hits
        elif 'reserve' in sym:
            a, = set(hits).intersection(group)
        elif 'serialize_newtype_struct' in sym:
            a, = [s for s in hits if set(group).intersection(calls(s))]
        elif sym.startswith('_ZN3rmp6encode'):
            w, = [w for w in deps if w['start'] in group and sym+'17h' in w['label']]
            a = registered(w)
            row.update(dependency=w['id'])
        else:
            require('SerializeStructVariant' in sym and 'serialize_field' in sym, 'unexpected helper')
            # The key and u32 paths call the same string and uint writers as the witness.
            candidates = [w for w in deps if sym+'17h' in w['label']
                          and len(calls(w['start'])) == 2 and set(calls(w['start'])) <= set(group)]
            w, = [w for w in candidates if any(i.mnemonic == 'mov' and i.op_str == 'edx, dword ptr [r15]'
                                                for i in ins(w['start']))]
            a = registered(w)
            row.update(dependency=w['id'], rejected=sorted(x['start'] for x in candidates if x != w))
        row.update(destination=a, target_length=len(im.body(a)), fixed_match=a in hits)
        return row

    result = {}
    for start, name in targets.items():
        witness = TARGETS[start][2]
        links, helpers = [], {}
        for f, (k, v) in funcs[name][2]:
            require(f['width'] == 4 and f['addend'] == -4, 'encoding')
            if k == 'symbol' and v in shared:
                k, v = shared[v]
            if k == 'bytes':
                require(f['kind'] == 2, 'PC32')
                key = bytes.fromhex(v)
                a, = [s for s in pool if im.at(s, len(key)) == key]
                link = dict(literal=key.decode(), destination=a)
            else:
                require(f['kind'] == 4 and k == 'symbol', 'PLT32')
                if v not in helpers:
                    helpers[v] = resolve(v, witness)
                link = dict(symbol=R.short(v), destination=helpers[v]['destination'])
            links.append(dict(f, **link))
        result[start] = (links, list(helpers.values()))
    return result


def compare(im, funcs, shared, control):
    names = {len(b): n for n, (_, b, _) in funcs.items() if '..LiquidateAction$GT$9serialize' in n}
    if control:
        print('default newtype inlining, lengths', sorted(names))
        require(877 in names and 1486 in names and not {820, 1478}.intersection(names), 'control')
        return
    targets = {a: names[n] for a, (n, _, _) in TARGETS.items()}
    forecast = predict(im, funcs, shared, targets, 0)
    require(forecast == predict(im, funcs, shared, targets, 255), 'redaction')
    records, bodies, original = [], b'', b''
    for a, (size, parent, witness) in TARGETS.items():
        require(im.at(parent+7142, 1) == b'\xe8' and im.operand(parent, 7143) == a, 'tag 10')
        name = targets[a]
        path, code, fields = funcs[name]
        target = im.body(a)
        links, helpers = forecast[a]
        require(len(target) == size and len(links) == 28, 'FDE or fields')
        masks = [f for f, _ in fields]
        raw = R.compare(code, target, masks)
        require(raw['relocation_qualified'], 'fixed bytes')

        def place(shift=None):
            out = bytearray(code)
            for i, link in enumerate(links):
                p = link['offset']
                require(out[p:p+4] == bytes(4), 'placeholder')
                val = link['destination'] - a - p - 4 + (8 if i == shift else 0)
                out[p:p+4] = val.to_bytes(4, 'little', signed=True)
            return bytes(out)

        placed = place()
        require(placed == target and all(place(i) != target for i in range(28)), 'placement')
        require(not R.compare(bytes([code[0]^1])+code[1:], target, masks)['relocation_qualified'], 'opcode')
        try:
            R.compare(code[:-1], target, masks)
        except ValueError as err:
            require('extent' in str(err), 'failure mode')
        else:
            raise ValueError('accepted short candidate')
        print(hex(a), 'unlinked', raw['raw_equal_bytes'], 'placed', len(placed), 'fields', len(links))
        for h in helpers:
            print(hex(h['destination']), h['length'], h['target_length'], h['fixed_match'], h.get('rejected', []))
        owned.M.unwind(im, path, name, a)
        records.append(dict(start=a, end=a+size, source_offset=len(bodies), symbol=R.short(name),
                            source_body_sha256=R.digest(code), placed_sha256=R.digest(placed), target_body_sha256=R.digest(target),
                            basis='literals', unlinked_sha256=R.digest(code), comparison=raw,
                            placements=links, witness=witness, helpers=helpers, relocations=masks))
        bodies += placed
        original += code
    print('00/ff agree. Rejected both opcode flips, both truncations and 56 shifts.')
    return records, bodies, original


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('directory', type=Path)
    for opt in ('build', 'control', 'write', 'register'):
        parser.add_argument('--'+opt, action='store_true')
    args = parser.parse_args()
    if args.build:
        build(args.directory, args.control)
    print('RE-005 #3912 node #115', R.SHA)
    image = R.Image(R.NODE.read_bytes())
    result = compare(image, *extract(args.directory), args.control)
    if args.control:
        sys.exit(0)
    rows, linked, unlinked = result
    doc = json.dumps(dict(target_sha256=R.SHA, records=rows), separators=(',', ':'), sort_keys=True) + '\n'
    files = {'comparison.json': doc.encode(), 'bodies.bin': linked, 'unlinked.bin': unlinked}
    for file, data in files.items():
        if args.write:
            (HERE / file).write_bytes(data)
        require((HERE / file).read_bytes() == data, file)
        print(file, R.digest(data))
    if args.register:
        R.REL = HERE.relative_to(R.ROOT).as_posix()
        require(R.register(image, [dict(r, refers=[]) for r in rows]) == (2, 2298), 'taken')
        items = {}
        for w in json.loads(R.SHARD.read_text())['windows']:
            if w['start'] in TARGETS:
                w['source']['path'] = R.REL + '/unlinked.bin'
                w['boundary_basis'] = 'Complete #115 .text FDE, tag 10 call and Rust STT_FUNC'
                items[w['id']] = w
        pins = json.loads((R.ROOT / 'research/byte-windows.json').read_text())['evidence_sha256']
        pins.update({R.REL+'/'+f: R.digest(data) for f, data in files.items()})
        replace_windows(R.ROOT, items, pins)
