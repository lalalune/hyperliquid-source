"""Static relocation prediction for two rmp-serde Vec<u64 newtype> writers."""
import argparse
import copy
import json
from pathlib import Path
import sys

sys.path.insert(0, 'research/work-items/RE-005-i3912-liquidate-rmp')
import liquidate as l
from byte_windows_io import replace_windows

R, require = l.R, l.require
HERE = Path(__file__).resolve().parent
# Map entry caller, call opcode, unrelated element sequence, integer newtype call.
TARGETS = {0x52f81d0: (0x530b3a0, 0x530b436, 0x52f91b0, 0x52f5590),
           0x52f2d00: (0x530b5b0, 0x530b646, 0x52f6790, 0x52f75f0)}


def predict(image, fill):
    im = copy.copy(image)
    im.ends = image.ends.copy()
    buf = bytearray(image.data)
    sec, = [s for s in im.sections if s['name'] == '.text']
    for a in TARGETS:
        pos = a - sec['address'] + sec['offset']
        buf[pos:pos+850] = bytes([fill])*850
        del im.ends[a]
    im.data = bytes(buf)
    rela, = [s for s in im.sections if s['name'] == '.rela.dyn']
    pointers = {p: v for p, k, v in R.rows(im.at(rela['address'], rela['size'])) if k == 8}
    result = {}
    for a, (_, _, witness, integer) in TARGETS.items():
        calls, indirect, literals = [], [], []
        for i in l.DIS.disasm(im.body(witness), witness):
            if i.mnemonic == 'call' and i.imm_size == 4:
                calls.append(i.operands[0].imm)
            if 'rip' in i.op_str:
                (indirect if i.mnemonic == 'call' else literals).append(i.address+i.size+i.disp)
        array, elem, again, end, regular, buffered, resume = calls
        alloc, free, panic, error, cleanup = indirect
        message, location = literals
        require(elem == again == regular and free == cleanup, 'sequence witness')
        require((buffered == elem) == (a == 0x52f81d0), 'owned fallback')
        require(im.at(integer, 1) == im.at(0x52f5590, 1) == b'\xe8', 'integer call')
        uint, fallback = im.operand(integer, 1), im.operand(0x52f5590, 1)
        require(im.at(message, 14) == b'expected tuple', 'reserved name error')
        require([pointers[x] for x in [alloc, free, panic, error, location]] ==
                [0x6355830, 0x635de30, 0x1681da0, 0x141e264, 0x43ec7e], 'RELATIVE')
        result[a] = [array, uint, uint, end, alloc, uint, fallback, free, message,
                     location, panic, error, cleanup, resume]
    return result


def compare(im, directory, narrow):
    functions, writers = {}, []
    for path in sorted(directory.glob('vec11.*.o')):
        if path.read_bytes()[:4] != b'\x7fELF':
            continue
        for n, b, f in R.read_object(path)[0]:
            functions[n] = (path, b, f)
            if '24serialize_newtype_struct' in n and len(b) > 200:
                writers.append(n)
    sizes = sorted(len(functions[n][1]) for n in writers)
    print('narrow' if narrow else 'wide', sizes)
    require(sizes == [850, 850], 'writers')
    links = predict(im, 0)
    require(links == predict(im, 255), 'redaction')
    records, original, placed = [], b'', b''
    for a, (parent, site, witness, integer) in TARGETS.items():
        require(parent <= site < im.ends[parent]-4 and im.at(site, 1) == b'\xe8'
                and im.operand(site, 1) == a and len(im.body(a)) == 850, 'caller or FDE')
        require(im.at(0x935e60, 21) == b'UnvalidatedCollection' and
                im.operand(site-18, 3) == 0x935e60, 'collection tag')
        # Owned uses the same write_uint object on both paths.
        name, = [n for n in writers if (functions[n][2][5][1] == functions[n][2][6][1])
                 == (links[a][5] == links[a][6])]
        obj, body, fields = functions[name]
        masks = [m for m, _ in fields]
        target = im.body(a)
        raw = R.compare(body, target, masks)
        if narrow:
            offsets = raw['non_relocation_difference_offsets']
            require(not raw['relocation_qualified'] and offsets[0] == 102, 'narrow control')
            print(hex(a), 'u32 fixed differences', offsets)
            continue
        require(raw['relocation_qualified'], 'fixed bytes')
        alt, = [s for s in TARGETS if s != a]
        diff = R.compare(body, im.body(alt), masks)['non_relocation_difference_offsets']
        require(diff == [82, 420, 425, 435], 'swapped writers')
        require([m['kind'] for m in masks] == [4, 4, 4, 4, 9, 4, 4, 9, 2, 2, 9, 9, 9, 4], 'types')
        out = bytearray(body)
        rows = []
        for (m, (kind, v)), dst in zip(fields, links[a], strict=True):
            p = m['offset']
            require(m['width'] == 4 and m['addend'] == -4 and out[p:p+4] == bytes(4), 'field')
            row = dict(m, destination=dst, referent=kind, value=v)
            if kind == 'bytes':
                require(im.at(dst, len(v)//2).hex() == v, 'literal')
            if kind == 'symbol' and v in functions and dst in im.ends:
                _, code, inner = functions[v]
                expected = im.body(dst)
                fixed = len(code) == len(expected) and R.compare(
                    code, expected, [u for u, _ in inner])['relocation_qualified']
                row.update(source_length=len(code), target_length=len(expected), fixed_match=fixed,
                           source_sha256=R.digest(code), target_sha256=R.digest(expected))
            rows.append(row)
            out[p:p+4] = (dst-a-p-4).to_bytes(4, 'little', signed=True)
            print(p, hex(dst), str(v)[-44:], row.get('source_length', '-'),
                  row.get('target_length', '-'), row.get('fixed_match', '-'))
        require(out == target, 'placed bytes')
        for m in masks:
            bad = out.copy()
            bad[m['offset']] ^= 1
            require(bad != target, 'field mutation')
        require(not R.compare(bytes([body[0]^1])+body[1:], target, masks)['relocation_qualified'], 'flip')
        print(hex(a), 'raw', raw['raw_equal_bytes'], 'placed', len(out), 'swap differences', diff)
        l.owned.M.unwind(im, obj, name, a)
        records.append(dict(start=a, end=im.ends[a], symbol=R.short(name), source_offset=len(placed),
                            source_body_sha256=R.digest(body), placed_sha256=R.digest(out), target_body_sha256=R.digest(target),
                            unlinked_sha256=R.digest(body), witness=witness, integer_call=integer, placements=rows,
                            comparison=raw, relocations=masks, basis='code'))
        original += body
        placed += out
    if narrow:
        return
    print('00/ff predictions agree. Rejected 28 field mutations and two opcode flips.')
    return records, original, placed


def main(args):
    im = R.Image(R.NODE.read_bytes())
    print('RE-005 #3912 node #115', R.SHA)
    result = compare(im, args.directory, args.narrow)
    if args.narrow:
        return
    rows, unlinked, linked = result
    doc = dict(target_sha256=R.SHA, records=rows)
    files = {'comparison.json': (json.dumps(doc, indent=1, sort_keys=True)+'\n').encode(),
             'unlinked.bin': unlinked, 'bodies.bin': linked}
    for f, data in files.items():
        if args.write:
            (HERE / f).write_bytes(data)
        require((HERE / f).read_bytes() == data, f)
        print(f, R.digest(data))
    if args.register:
        R.REL = HERE.relative_to(R.ROOT).as_posix()
        R.SHARD = R.SHARD.with_name('dep-vendored-crates-06.json')
        require(R.register(im, [dict(r, refers=[]) for r in rows]) == (2, 1700), 'taken')
        changes = {}
        for item in json.loads(R.SHARD.read_text())['windows']:
            if item['start'] in TARGETS:
                mode = 'owned' if item['start'] == 0x52f81d0 else 'borrowed'
                item['source']['path'] = R.REL + '/unlinked.bin'
                item.update(label=f'rmp-serde 1.3.0 serialize_newtype_struct Vec<Item(u64)> ({mode})',
                            boundary_basis='Complete #115 .text FDE and Rust STT_FUNC')
                require(item['component'] == 'foundation' and item['dependency'] == 'vendored-crates',
                        'dependency allocation')
                changes[item['id']] = item
        pins = json.loads((R.ROOT / 'research/byte-windows.json').read_text())['evidence_sha256']
        pins.update({R.REL+'/'+f: R.digest(data) for f, data in files.items()})
        replace_windows(R.ROOT, changes, pins)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('directory', type=Path)
    for option in ('write', 'narrow', 'register'):
        parser.add_argument('--'+option, action='store_true')
    main(parser.parse_args())
