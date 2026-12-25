#!/usr/bin/env python3
"""The greeting decoder 0x2ce1590 of node #115 with plain rustc: verify.py [--self-test] [--rebuild] [--write]

closure.py of RE-006-node115-transport-unwind-closure-dec24 compares extent, code outside relocation fields, unwind record
and direct branches. Here, in addition: the four data operands name the type names and variant ranges of the source.
Nothing built is linked or run.
"""
import copy
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-006-node115-transport-unwind-closure-dec24'))
import closure  # noqa: E402

require, START = closure.require, 0x2ce1590
WINDOWS = {START: 'greeting'}
# operand -> what it names: a type name, or min and max of AllowedEnumVariants::Range behind its zero tag
DATA = {243: struct.pack('<IIII', 0, 0, 0, 0), 252: b'TcpId', 352: b'BroadcastGroup', 364: struct.pack('<IIII', 0, 0, 0, 1)}


def greeting(out, env):
    return [closure.cargo(HERE / 'harness', out, env)]


def controls(target, header, rows, windows):
    """The controls of closure.py for functions without an exception table."""
    base = next(r for r in rows if int(r['start'], 16) == START)
    start = int(base['start'], 16)
    flip = closure.flip
    cases = {'CFA program bit': lambda r: flip(r, 'cfa', len(r['cfa']) // 4), 'CIE bit': lambda r: flip(r, 'cie', 9),
             'code digest bit': lambda r: flip(r, 'masked_sha256'), 'range': lambda r: r.update(bytes=r['bytes'] + 1),
             'personality': lambda r: r.update(personality='other_personality'), 'exception table': lambda r: r.update(lsda='ff'),
             'four DW_CFA_nop more': lambda r: r.update(cfa=r['cfa'] + '00000000'),
             'relocation field removed': lambda r: r['fields'].pop(),
             'branch field': lambda r: r['branches'].__setitem__(0, r['branches'][0] - 1),
             '.eh_frame_hdr entry bit': None}
    for name, damage in cases.items():
        row, table = copy.deepcopy(base), dict(header)
        if damage:
            damage(row)
        else:
            table[start] ^= 1
        try:
            closure.verdict(target, table, row, windows)
        except ValueError as error:
            print(f'control rejected: {name} ({error})')
        else:
            raise SystemExit(f'control accepted: {name}')


def operands(target, code):
    s = target.secs['.rodata']
    for at, want in DATA.items():
        va = START + at + 4 + struct.unpack_from('<i', code, at)[0]
        require(s['address'] <= va < s['address'] + s['size'], f'+{at}: outside .rodata')
        require(len(want) != 16 or va % 4 == 0, f'+{at}: a range is aligned to 4 bytes')
        where = s['offset'] + va - s['address']
        require(bytes(target.data[where:where + len(want)]) == want, f'+{at}: other content')


closure.controls = controls


def main():
    code, target = closure.main(HERE, 'transport', WINDOWS, {'greeting': greeting}), closure.uc.load_target()
    source = (HERE / 'verify.py').read_text() + (HERE / 'harness/Cargo.toml').read_text()
    require('passes' + '=' not in source and 'llvm' + '-args' not in source, 'a compiler option')
    body = bytes(target.body(START, target.fdes[START]['end'] - START))
    operands(target, body)
    print('the four data operands name "TcpId", "BroadcastGroup" and the ranges 0..=0 and 0..=1')
    if '--self-test' in sys.argv:
        for at in DATA:
            wrong = bytearray(body)
            wrong[at] ^= 1
            try:
                operands(target, wrong)
            except ValueError as error:
                print(f'control rejected: data operand bit ({error})')
            else:
                raise SystemExit(f'control accepted: data operand bit +{at}')
    return code


if __name__ == '__main__':
    sys.exit(main())
