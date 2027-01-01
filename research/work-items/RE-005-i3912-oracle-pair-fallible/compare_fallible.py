"""Static relocation prediction for the fallible SetGlobalOracleKindMap writer."""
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
TARGET = 0x52f16b0
WITNESS = 0x52fa910


def predict(image, fill):
    im = copy.copy(image)
    im.ends = image.ends.copy()
    buf = bytearray(image.data)
    sec, = [s for s in im.sections if s['name'] == '.text']
    pos = TARGET - sec['address'] + sec['offset']
    buf[pos:pos+771] = bytes([fill])*771
    del im.ends[TARGET]
    im.data = bytes(buf)
    calls, literals = [], []
    for i in l.DIS.disasm(im.body(WITNESS), WITNESS):
        if i.mnemonic == 'call' and i.imm_size == 4:
            calls.append(i.operands[0].imm)
        if 'rip' in i.op_str:
            literals.append(i.address+i.size+i.disp)
    string, second, third, end, grow, reserve, grow2, again = calls
    message, = literals
    require(string == second == third and grow == grow2 and reserve == again, 'tuple witness')
    require(im.at(message, 21) == b'expected i8 and bytes', 'extension error')
    return [string, string, end, message] + [grow, reserve]*3


def compare(im, directory, control):
    functions, writers = {}, []
    for path in sorted(directory.glob('oracle_pair.*.o')):
        if path.read_bytes()[:4] != b'\x7fELF':
            continue
        for n, b, f in R.read_object(path)[0]:
            functions[n] = (path, b, f)
            if '24serialize_newtype_struct' in n and len(b) > 200:
                writers.append(n)
    sizes = sorted(len(functions[n][1]) for n in writers)
    print(control or 'fallible optional strings', sizes)
    if control:
        require(sizes == [dict(plain=359, control=627, required=414)[control]], 'control')
        return
    require(sizes == [771], 'writer')
    links = predict(im, 0)
    require(links == predict(im, 255), 'redaction')
    a = TARGET
    require(len(im.body(a)) == 771 and im.at(0x91b7a7, 22) == b'SetGlobalOracleKindMap',
            'FDE and type name')
    parent = 0x52f63a0
    for site in (0x52f649b, 0x52f64e1, 0x52f65f5):
        require(parent <= site < im.ends[parent]-4 and im.at(site, 1) == b'\xe8'
                and im.operand(site, 1) == a, 'caller')
    require(im.operand(0x52f6487, 3) == 0x91b7a7, 'name operand')
    name, = [n for n in writers if len(functions[n][1]) == 771]
    obj, body, fields = functions[name]
    masks = [m for m, _ in fields]
    target = im.body(a)
    raw = R.compare(body, target, masks)
    require(raw['relocation_qualified'], 'fixed bytes')
    require([m['kind'] for m in masks] == [4, 4, 4, 2] + [4]*6, 'types')
    require([m['offset'] for m in masks] == [184, 258, 314, 333, 396, 487, 543, 604, 659, 758], 'offsets')
    out = bytearray(body)
    rows = []
    expected_roles = ['write_str', 'write_str', 'SerializeTuple$GT$3end', 'expected i8 and bytes']
    expected_roles += ['finish_grow', 'do_reserve_and_handle']*3
    for (m, (kind, v)), dst, role in zip(fields, links, expected_roles, strict=True):
        p = m['offset']
        require(m['width'] == 4 and m['addend'] == -4 and out[p:p+4] == bytes(4), 'field')
        label = v.split('.llvm.')[0]
        if kind == 'symbol':
            require(role in label and dst in im.ends, 'callee')
        else:
            require(kind == 'bytes' and v == role.encode().hex(), 'literal relocation')
        row = dict(m, destination=dst, referent=kind, value=label)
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
        print(p, hex(dst), label[-44:], row.get('source_length', '-'),
              row.get('target_length', '-'), row.get('fixed_match', '-'))
    require(out == target and im.ends[a] == a+771, 'placed bytes')
    try:
        R.compare(body[:-1], target, masks)
    except ValueError as error:
        require('extent' in str(error), 'unexpected truncation failure')
    else:
        raise ValueError('short input accepted')
    require(im.at(0x52f1709, 3) == im.at(0x52f1712, 3) == bytes.fromhex('4939f5'), 'capacity checks')
    for m in masks:
        bad = out.copy()
        bad[m['offset']] ^= 1
        require(bad != target, 'field mutation')
    require(not R.compare(bytes([body[0]^1])+body[1:], target, masks)['relocation_qualified'], 'flip')
    print(hex(a), 'raw', raw['raw_equal_bytes'], 'placed', len(out))
    l.owned.M.unwind(im, obj, name, a)
    record = dict(start=a, end=im.ends[a], symbol=R.short(name), source_offset=0,
                  source_body_sha256=R.digest(body), placed_sha256=R.digest(out), target_body_sha256=R.digest(target),
                  unlinked_sha256=R.digest(body), witness=WITNESS, placements=rows,
                  comparison=raw, relocations=masks, basis='code')
    print('00/ff predictions agree. Rejected ten field mutations, truncation and one opcode flip.')
    return [record], body, bytes(out)


def main(args):
    im = R.Image(R.NODE.read_bytes())
    print('RE-005 #3912 node #115', R.SHA)
    result = compare(im, args.directory, args.control)
    if args.control:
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
        require(R.register(im, [dict(r, refers=[]) for r in rows]) == (1, 771), 'taken')
        changes = {}
        for item in json.loads(R.SHARD.read_text())['windows']:
            if item['start'] == TARGET:
                item['source']['path'] = R.REL + '/unlinked.bin'
                item.update(label='rmp-serde 1.3.0 SetGlobalOracleKindMap tuple newtype (fallible writer)',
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
    parser.add_argument('--control', choices=['required', 'control', 'plain'])
    for option in ('write', 'register'):
        parser.add_argument('--'+option, action='store_true')
    main(parser.parse_args())
