#!/usr/bin/env python3
"""The exemption closure 0x4783530 of the rate-bucket constructor of node #115: verify.py [--self-test] [--rebuild] [--write]

--rebuild compiles the constructor twice at the same time, each with an empty CARGO_HOME, and follows the relocation at
+846 to the function whose address it stores. Nothing compiled is linked or run; the node is only parsed.
"""
from concurrent.futures import ThreadPoolExecutor
import copy
import json
from pathlib import Path
import struct
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-006-node115-transport-4of4-dec24-rate-buckets-call-once'))
import verify as maker  # noqa: E402

closure, uc, require = maker.closure, maker.uc, maker.require
OWNER, FIELD, START = 0x4784130, 846, 0x4783530
SHARD = closure.ROOT / 'research/byte-windows/serialization-mod-dec24-transport-closures.json'


def compiled(out):
    """The record of the function that the compiled constructor names at FIELD."""
    (out / 'home').mkdir(parents=True)
    deps = maker.compile_spelling('chosen', out, closure.environment(out / 'home'))
    obj, section, offset, _ = maker.constructor(deps)
    kind, symbol, addend = obj.relocations(section)[offset + FIELD]
    _, _, home, value, _ = obj.syms[symbol]
    at = value + addend + 4  # R_X86_64_PC32 of a lea: S + A + 4 is the address loaded
    names, home, at, size = next(f for f in obj.functions() if f[1:3] == (home, at))
    body, fields = obj.body(home, at, size)
    frame = obj.frame(home, at)
    symbols = sorted(n.rsplit('17h', 1)[0] for n in names)
    return {'start': hex(START), 'bytes': size, 'symbol': symbols[0], 'named_by': [hex(OWNER), FIELD, kind],
            'body': body.hex(), 'fields': [list(f) for f in fields], 'cfa': frame['cfa'].hex(), 'cie': frame['cie'].hex(),
            'personality': frame['personality'], 'lsda': frame['lsda'] and frame['lsda'].hex()}


def rebuild():
    (closure.ROOT / 'work').mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=closure.ROOT / 'work') as tmp, ThreadPoolExecutor(2) as pool:
        first, second = pool.map(compiled, (Path(tmp) / 'a', Path(tmp) / 'b'))
    require(first == second, 'the two builds differ')
    print('constructor built twice, registry-free, empty CARGO_HOME: records identical')
    return first


def check(target, header, row, placed, field=FIELD):
    """Raise ValueError unless the compiled function is the one #115 has at START and names at OWNER + field."""
    require(int(row['start'], 16) == START and START in target.fdes, 'not an FDE start of #115')
    want = target.frame(START)
    require(row['bytes'] == want['range'], 'range')
    require(row['fields'] == [], 'the body has a relocation field')
    require(bytes.fromhex(row['body']) == placed == target.body(START, want['range']), 'body')
    for name in ('cfa', 'cie'):
        require(bytes.fromhex(row[name]) == want[name], name)
    require(row['personality'] == want['personality'] and row['lsda'] == want['lsda'], 'personality or LSDA')
    require(header.get(START) == target.fdes[START]['fde'], '.eh_frame_hdr entry')
    code = target.body(OWNER, field + 4)
    require(code[field - 3:field] == b'\x48\x8d\x05' or code[field - 3] in (0x48, 0x4c) and code[field - 2] == 0x8d,
            'no lea before the field')
    to = OWNER + field + 4 + struct.unpack_from('<i', code, field)[0]
    require(to == START, f'the constructor names {to:#x}')


def controls(target, header, row, placed):
    def flip(name, at=0):
        def damage(r):
            raw = bytearray.fromhex(r[name])
            raw[at] ^= 1
            r[name] = raw.hex()
        return damage
    cases = {'body bit, opcode': flip('body'), 'body bit, operand': flip('body', 1), 'body bit, return': flip('body', 2),
             'CFA bit': flip('cfa'), 'CIE bit': flip('cie', 9), 'range': lambda r: r.update(bytes=4),
             'start': lambda r: r.update(start=hex(START + 1)), 'relocation field': lambda r: r.update(fields=[[1, 1]]),
             'personality': lambda r: r.update(personality='rust_eh_personality')}
    tries = {}
    for name, damage in cases.items():
        bad = copy.deepcopy(row)
        damage(bad)
        tries[name] = (header, bad, placed, FIELD)
    tries['placed.bin bit'] = (header, row, bytes([placed[0] ^ 1]) + placed[1:], FIELD)
    tries['.eh_frame_hdr entry bit'] = ({**header, START: header[START] ^ 1}, row, placed, FIELD)
    tries['field one byte early'] = (header, row, placed, FIELD - 1)
    for name, args in tries.items():
        try:
            check(target, *args)
        except ValueError as error:
            print(f'control rejected: {name} ({error})')
        else:
            raise SystemExit(f'control accepted: {name}')


def main():
    path = HERE / 'records.json'
    if {'--rebuild', '--write'} & set(sys.argv):
        row = rebuild()
        if '--write' in sys.argv:
            path.write_text(json.dumps([row], indent=1) + '\n')
            (HERE / 'placed.bin').write_bytes(bytes.fromhex(row['body']))
        require(json.loads(path.read_text()) == [row], 'rebuilt record differs from records.json')
        print('rebuilt record equals records.json')
    (row,), placed = json.loads(path.read_text()), (HERE / 'placed.bin').read_bytes()
    target = uc.load_target()
    header = closure.header_entry(target)
    check(target, header, row, placed)
    from unwind_registry import frame_digest, frame_sizes
    frame = target.frame(START)
    fde, lsda = frame_sizes(frame)
    table = ('start\tcomponent\tcode_bytes\tresult\trecord\tfde_bytes\tlsda_bytes\tharness\tfde_position\tsymbol\n' +
             '\t'.join(map(str, (row['start'], 'transport', row['bytes'], 'equal', frame_digest(frame), fde, lsda,
                                 'rate-buckets', '-', row['symbol']))) + '\n')
    if '--write' in sys.argv:
        (HERE / 'results.tsv').write_text(table)
    require((HERE / 'results.tsv').read_text() == table, 'results.tsv')
    print(f'{START:#x}: {row["bytes"]} bytes, no relocation field, equal #115; FDE, CIE and .eh_frame_hdr entry equal; '
          f'its address is stored by {OWNER:#x}+{FIELD} in the build and in #115')
    if '--self-test' in sys.argv:
        controls(target, header, row, placed)


if __name__ == '__main__':
    main()
