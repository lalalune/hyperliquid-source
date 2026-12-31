"""Compare the borrowed Locus counter writer and its omission predicate."""
import argparse
import json
from pathlib import Path
import struct
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-010-i3919-exchange-locus-sinks'))
from replay import SHA, census, require, sha, unwind

START = 0x2c6de30
EMPTY = 0x26a1db0
KEYS = ('tn', 'vn', 'tc', 'sc', 'to', 'so', 'ac', 'ad')
TARGET = dict(empty=EMPTY, write_map_len=0x25e7670, write_array_len=0x25e7940,
              write_str=0x25e8750, write_uint=0x25e9c70, AbstractionCounters=0x2418800)
CONTROLS = {'mixed': [], 'scalar': [260, 261, 343, 344, 416, 417, 494, 495],
            'reversed': [260, 261, 343, 344, 416, 417, 494, 495, 570, 571, 648, 649, 803, 804]}


def roles():
    yield from ('empty', 'write_map_len', 'write_array_len')
    for key in KEYS:
        if key == 'ac':
            yield 'empty'
        yield key
        yield 'write_str'
        yield 'AbstractionCounters' if key == 'ac' else 'write_uint'


def extract(directory, image, variant):
    paths = sorted((directory / variant).glob('borrow.borrow*.rcgu.o'))
    require(len(paths) == 8, 'codegen units')
    funcs = {}
    for path in paths:
        obj = census.Obj(path)
        for fn in obj.funcs:
            funcs.setdefault(fn[0], []).append((path, obj, fn))
    name, = [n for n in funcs if '..ExchangeCounters$GT$9serialize17h' in n]
    (path, obj, (_, body, fields, sec, pos)), = funcs[name]
    frame = unwind.Object(path.read_bytes()).frame(sec, pos)
    require(len(body) == frame['range'] == image.fdes[START]['end'] - START == 981, 'extent')
    require(frame['lsda'] is None and unwind.cause(frame, image.frame(START)) == 'equal', 'frame')
    helpers, rows = {}, []
    for role, (x, typ, sym, add) in zip(roles(), fields, strict=True):
        symbol = sym.name or obj.sections[sym['st_shndx']].name
        require(add == -4 and body[x:x+4] == bytes(4), 'addend and placeholder')
        if role in KEYS:
            idx, off, size = obj.referent(sym, 0)
            data = obj.bytes(idx)
            require(typ == 2 and data[off:off+(size or len(data))] == role.encode(), 'source key')
            dest = 0x60cced + 2 * KEYS.index(role)
            start = image._offset('.rodata', dest)
            require(image.data[start:start+2] == role.encode(), 'target key')
        else:
            dest = TARGET[role]
            require(typ == 4 and body[x-1] == 0xe8 and role in symbol, 'call symbol')
            (src, owner, fn), = funcs[symbol.removeprefix('.text.')]
            end = image.fdes[dest]['end']
            entry = dict(symbol=fn[0], length=len(fn[1]), sha256=sha(fn[1]),
                         start=dest, end=end, target_sha256=sha(image.body(dest, end-dest)))
            if role == 'empty':
                entry.update(predicate(image, src, owner, fn))
            require(helpers.setdefault(role, entry) == entry, 'callee identity')
        rows.append(dict(offset=x, type=typ, addend=add, role=role, symbol=symbol, dest=dest))
    raw = image.body(START, len(body))
    masked = {r['offset']+j for r in rows for j in range(4)}
    diff = [j for j, (a, b) in enumerate(zip(body, raw)) if j not in masked and a != b]
    require(diff == CONTROLS[variant], f'{variant} differing bytes {diff}')
    return name, body, rows, helpers, frame['cie'].hex(), frame['cfa'].hex()


def predicate(image, src, obj, fn):
    _, body, fields, sec, pos = fn
    (x, typ, sym, add), = fields
    require((x, typ, add) == (65, 2, -4), 'SIMD constant operand')
    idx, off, _ = obj.referent(sym, 0)
    literal = obj.bytes(idx)[off:off+16]
    addr = image._offset('.rodata', 0x456700)
    require(literal == image.data[addr:addr+16], 'predicate constant')
    f = unwind.Object(src.read_bytes()).frame(sec, pos)
    require(unwind.cause(f, image.frame(EMPTY)) == 'equal', 'predicate frame')
    placed = bytearray(body)
    struct.pack_into('<i', placed, x, 0x456700 - (EMPTY+x+4))
    require(placed == image.body(EMPTY, 215), 'predicate placement')
    return dict(literal=literal.hex(), address=0x456700, offset=x, unwind='equal')


def compare(image, source):
    name, body, rows, helpers, cie, cfa = source
    frame = image.frame(START)
    raw = image.body(START, len(body))
    masks = [{k: row[k] for k in ('offset', 'type', 'addend')} for row in rows]
    slots = [(r['offset'], 4) for r in rows]
    hits = [a for a, f in image.fdes.items() if f['end']-a == len(body)
            and unwind.same_code(body, slots, image.body(a, len(body)))]
    require(hits == [START], 'same-size FDE census')
    result = census.byte_progress.compare(body, raw, masks)
    require(result['relocation_qualified'], 'relocation comparison')
    placed = bytearray(body)
    for r in rows:
        x = r['offset']
        disp = r['dest'] - (START+x+4)
        struct.pack_into('<i', placed, x, disp)
        require(struct.pack('<i', disp+1) != raw[x:x+4], 'shifted destination')
    require(placed == raw and placed[:-1] != raw and placed+b'\0' != raw, 'placement')
    for j in range(len(body)):
        placed[j] ^= 1
        require(placed != raw, 'single-byte corruption')
        placed[j] ^= 1
    return dict(start=START, end=START+len(body), offset=0, component='exchange', dependency=None,
                symbol='Locus ctr ExchangeCounters borrowed MessagePack writer', compiled=name,
                body_sha256=sha(body), target_body_sha256=sha(raw), raw_equal_bytes=result['raw_equal_bytes'],
                relocations=masks, operands=rows, helpers=helpers, cie=cie, cfa=cfa, fde=frame['fde'],
                record=image._record_bytes(frame['fde']).hex())


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('builds', type=Path, nargs=2)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    require(args.builds[0].resolve() != args.builds[1].resolve(), 'distinct directories')
    image = unwind.load_target()
    require(sha(image.data) == SHA, 'node digest')
    print(HERE.name, 'Linux x86-64 node #115', SHA)
    caller = 0x2b70aa0
    code = image.body(caller, image.frame(caller)['range'])
    ops = {pc: (op, arg) for pc, _, op, arg in Cs(CS_ARCH_X86, CS_MODE_64).disasm_lite(code, caller)}
    require(ops[0x2b70adc] == ('jmp', hex(START)) and ops[0x2b70ac3] == ('call', hex(TARGET['write_str'])),
            'caller edges')
    key = 0x2b70ab8 + struct.unpack_from('<i', code, 0x14)[0]
    off = image._offset('.rodata', key)
    require(key == 0x604fd6 and image.data[off:off+3] == b'ctr', 'caller key')
    controls = {}
    for variant in CONTROLS:
        a, b = [extract(d, image, variant) for d in args.builds]
        require(a == b, 'build drift')
        print(variant, sha(a[1]), 'differences outside operands', CONTROLS[variant])
        if variant == 'mixed':
            row, body = compare(image, a), a[1]
        else:
            controls[variant] = dict(body_sha256=sha(a[1]), differences=CONTROLS[variant],
                                     offsets=[r['offset'] for r in a[2]])
    for role, helper in row['helpers'].items():
        print(role, hex(helper['start']), 'source', helper['length'], 'target', helper['end']-helper['start'])
    doc = dict(target_sha256=SHA, crate='locus', windows=[row], windows_total=1, bytes_total=len(body),
               raw_equal_bytes=row['raw_equal_bytes'], caller=caller, caller_sha256=sha(code), controls=controls)
    print(hex(START), 'two builds, one FDE', len(body), 'raw', row['raw_equal_bytes'],
          'outside operands', len(body)-len(row['operands'])*4, 'unwind equal')
    print('ctr tail 0x2b70adc, 28 shifted operands, 981 bit flips and two length changes rejected')
    for file, data in [('census.json', (json.dumps(doc, indent=1, sort_keys=True)+'\n').encode()), ('bodies.bin', body)]:
        if args.write:
            (HERE / file).write_bytes(data)
        require((HERE / file).read_bytes() == data, 'drift ' + file)
    census.HERE = HERE
    census.verify()
    if args.register:
        census.register()


if __name__ == '__main__':
    main()
