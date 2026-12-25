#!/usr/bin/env python3
"""The peer address serializers 0x26a71c0 and 0x5a2ff40 of node #115 from unmodified serde: verify.py [--self-test] [--rebuild] [--write]

closure.py of RE-006-node115-transport-unwind-closure-dec24 compares extent, code outside relocation fields, unwind record
and direct branches; HELPERS are the functions of the same build that the serializers call. Here, in addition: the text
that the one data operand names. Nothing built is linked or run.
"""
import copy
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-006-node115-transport-unwind-closure-dec24'))
import closure  # noqa: E402

require = closure.require
SERIALIZERS, HELPERS = (0x26a71c0, 0x5a2ff40), (0x25bf330, 0x231e050)
WINDOWS = dict.fromkeys((*SERIALIZERS, *HELPERS), 'peer')
KEY, LENGTH = 0x45, 0x4a  # the operand of `lea rsi, [key]` and that of `mov edx, length`


def peer(out, env):
    return [closure.cargo(HERE / 'harness', out, env)]


def controls(target, header, rows, windows):
    """The controls of closure.py for functions without an exception table."""
    base = next(r for r in rows if int(r['start'], 16) == SERIALIZERS[0])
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


def key(target, start, code):
    """Text of the variant that a serializer writes."""
    require(code[KEY - 3:KEY] == b'\x48\x8d\x35' and code[LENGTH - 1] == 0xba, f'{start:#x}: not the key operand')
    va, size = start + KEY + 4 + struct.unpack_from('<i', code, KEY)[0], struct.unpack_from('<I', code, LENGTH)[0]
    s = target.secs['.rodata']
    require(s['address'] <= va < s['address'] + s['size'], f'{start:#x}: key outside .rodata')
    at = s['offset'] + va - s['address']
    return bytes(target.data[at:at + size]).decode()


closure.controls = controls


def main():
    code, target = closure.main(HERE, 'transport', WINDOWS, {'peer': peer}), closure.uc.load_target()
    require('Ip(Ipv4Addr)' in (HERE / 'harness/main.rs').read_text(), 'the variant in the source')
    for start in SERIALIZERS:
        body = bytearray(target.body(start, target.fdes[start]['end'] - start))
        require(key(target, start, body) == 'Ip', f'{start:#x}: another key')
        print(f'{start:#x}: the key is "Ip", the variant of the source')
        if '--self-test' in sys.argv:
            body[KEY] ^= 1
            try:
                require(key(target, start, body) == 'Ip', f'{start:#x}: another key')
            except ValueError as error:
                print(f'control rejected: key operand bit ({error})')
            else:
                raise SystemExit('control accepted: key operand bit')
    return code


if __name__ == '__main__':
    sys.exit(main())
