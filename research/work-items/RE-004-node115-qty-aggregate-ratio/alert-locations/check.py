"""Static #3908 evidence for the two quantity aggregate alert call sites."""
import json
import struct
import subprocess
import sys
from pathlib import Path

PACKET = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PACKET))
import census  # noqa: E402


def require(condition, detail):
    if not condition:
        raise ValueError(detail)


def instructions(start, end):
    # Disassemble the pinned ELF without invoking the node.
    text = subprocess.check_output([
        'objdump', '-d', '-M', 'intel', '--no-show-raw-insn',
        f'--start-address={start:#x}', f'--stop-address={end:#x}',
        str(census.ROOT / census.TARGET),
    ], text=True)
    result = {}
    for line in text.splitlines():
        address, _, instruction = line.partition(':')
        if address.strip() and all(c in '0123456789abcdef' for c in address.strip()):
            result[int(address, 16)] = ' '.join(instruction.split('#')[0].split())
    return result


def main():
    data, text, fdes = census.load_target()
    doc = json.loads((PACKET / 'windows.json').read_bytes())
    first, copy, fields = census.registered_windows(doc, census.load_registry(census.ROOT))
    census.check_referents(data, text, doc, fields)
    secs = {s['name']: s for s in census.sections(data)}

    def read(section, address, size):
        s = secs[section]
        pos = address - s['address']
        require(0 <= pos <= s['size'] - size, (section, address))
        pos += s['offset']
        return data[pos:pos + size]

    rela = secs['.rela.dyn']
    relative = {p: a for p, k, a in struct.iter_unpack(
        '<QQq', read('.rela.dyn', rela['address'], rela['size'])) if k == 8}

    def location(slot):
        _, length, line, column = struct.unpack('<QQII', read('.data.rel.ro', slot, 24))
        path = read('.rodata', relative[slot], length).decode()
        print(f'{slot:#x} -> {relative[slot]:#x} {path}:{line}:{column}')
        return path, line, column

    print('node #115', census.sha(data))
    print('seven [offset, operand, first VA, second VA] entries', fields)
    require([r[0] for r in fields] == [139, 146, 153, 278, 295, 381, 398], 'unexpected fields')
    for column, owner in enumerate((first, copy), 2):
        start, end = owner['start'], owner['end']
        require(fdes[start] == end == start + 490, 'aggregate FDE')
        ins = instructions(start, end)
        a, got, b, *rest = [r[column] for r in fields]
        require(rest == [b, a, b, a] and got == 0x64e4ea8, 'reloaded destinations')
        for off, expected in [(0xf8, 'mov rsi,r8'), (0x10c, 'call r9'),
                              (0x161, 'mov rsi,r10'), (0x173, 'call r9')]:
            require(ins[start + off] == expected, (hex(start + off), expected))
        for row, reg in zip(fields, ('r8', 'r9', 'r10', 'r10', 'r8', 'r10', 'r8'), strict=True):
            pc = start + row[0] - 3
            prefix = 'mov r9,QWORD PTR [rip+' if reg == 'r9' else f'lea {reg},[rip+'
            require(ins[pc].startswith(prefix), (hex(pc), ins[pc]))
        print(owner['id'], hex(start), hex(end), owner['target_body_sha256'])
        for address, line in ((a, 831), (b, 833)):
            require(location(address) == ('l1/src/qtys/mod.rs', line, 1), 'wrong quantity location')

    alert = relative[0x64e4ea8]
    require((alert, fdes[alert]) == (0x4524e40, 0x4524fb1), 'alert helper FDE')
    helper = instructions(alert, fdes[alert])
    reads = [(pc, op) for pc, op in helper.items() if '[rsi' in op]
    print('helper', hex(alert), 'direct RSI reads', reads)
    require(reads == [(0x4524e7e, 'movups xmm0,XMMWORD PTR [rsi]'),
                      (0x4524e81, 'mov eax,DWORD PTR [rsi+0x10]')], 'unexpected location reads')
    for slot, pc, expected in [
        (0x642d3e0, 0x22e4c65, ('l1/src/clearinghouse/oracle/oracle.rs', 438, 18)),
        (0x64bc890, 0x5afeec7, ('l1/src/bridge2.rs', 477, 60)),
    ]:
        require(instructions(pc, pc + 7)[pc].startswith('lea '), 'adjacent location LEA')
        disp, = struct.unpack('<i', read('.text', pc + 3, 4))
        require(pc + 7 + disp == slot + 24 and location(slot + 24) == expected, 'adjacent record')
        print(f'independent LEA at {pc:#x} names {slot + 24:#x}')

    # A displacement change inside the compiler mask must still fail the referent check.
    changed = bytearray(data)
    offset = copy['start'] - text['address'] + text['offset']
    struct.pack_into('<i', changed, offset + 153, 0x64bc8a8 - (copy['start'] + 157))
    result = census.compare((PACKET / 'bodies.bin').read_bytes(),
                            changed[offset:offset + 490], doc['relocations'][1])
    require(result['relocation_qualified'], 'control must stay within a compiler relocation')
    try:
        census.check_referents(changed, text, doc, fields)
    except ValueError as error:
        require('referents disagree' in str(error), error)
        print('rejected +153 redirected to adjacent bridge2 record despite qualified comparison')
    else:
        raise AssertionError('accepted the adjacent record')


if __name__ == '__main__':
    main()
