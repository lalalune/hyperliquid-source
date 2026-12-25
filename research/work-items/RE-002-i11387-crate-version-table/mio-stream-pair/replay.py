"""RE-002 #11387. Resolve Mio's duplicate pair definitions and cleanup."""
import importlib.util
import struct
import tempfile
from pathlib import Path

assert __debug__
spec = importlib.util.spec_from_file_location(
    'tcp', Path(__file__).resolve().parents[1]/'mio-tcp-imports/replay.py')
tcp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tcp)
image = tcp.image
pair = 0x475b160


def relative(slot):
    line, = [s for s in tcp.rel if s.startswith(f'{slot:016x} ') and 'R_X86_64_RELATIVE' in s]
    print(line)
    return int(line.split()[-1], 16)


def fields(obj, sec):
    block = tcp.run('objdump', '-r', obj).split('RELOCATION RECORDS FOR ['+sec+']:\n')[1]
    return [line.split() for line in block.split('\n\n')[0].splitlines()[1:]]


def datum(obj, name):
    row, = [s.split() for s in tcp.run('objdump', '-t', obj).splitlines()
            if s.endswith(' '+name)]
    off, size = int(row[0], 16), int(row[4], 16)
    data = tcp.section(obj, row[3])[off:off+size]
    assert len(data) == size
    return data


def verify(objects):
    tcp.caller(0x5cfced2, pair)
    _, start, body = tcp.frame(0x5cfcec0)
    assert start == 0x5cfcec0 and body[13:18] == bytes.fromhex('be01000000')
    print('caller type', body[13:18].hex())
    assert ' .data.rel.ro ' in tcp.sections and '00000000063f3c20 63f1c20' in tcp.sections
    path_va = relative(0x6496020)
    record = image[0x6494020:0x6494038]
    ptr, length, line, col = struct.unpack('<QQII', record)
    path = image[path_va:path_va+length]
    print('target Location', record.hex(), path)
    assert (ptr, line, col) == (0, 707, 61)
    assert relative(0x64df770) == 0x1680bd0
    sections = [(o, s) for o in objects for s in tcp.parts(o) if s.startswith('.text._ZN3mio3sys4unix3uds')]
    bodies = []
    for kind, tag in [('datagram', 2), ('stream', 1)]:
        o, wrapper = next((o, s) for o, s in sections if kind+'4pair17h' in s)
        code = tcp.section(o, wrapper)
        (at, reloc, expr), = fields(o, wrapper)
        assert code == b'\xbe'+struct.pack('<I', tag)+b'\xe9'+bytes(4)
        assert int(at, 16) == 6 and reloc == 'R_X86_64_PLT32'
        print(wrapper, code.hex(), expr)
        symbol, addend = expr.split('-')
        assert int(addend, 16) == 4 and 'uds4pair17h' in symbol
        (obj, sec), = [(o, s) for o, s in sections if s == '.text.'+symbol]
        bodies.append(tcp.section(obj, sec))
        refs = [name.split('-')[0] for _, k, name in fields(obj, sec) if k == 'R_X86_64_PC32']
        message, location = refs[:2]
        assert refs == [message, location]*2
        assert datum(obj, message) == image[0x458e10:0x458e18] == b'fd != -1'
        loc = datum(obj, location)
        (at, k, file_sym), = fields(obj, '.data.rel.ro.'+location)
        assert int(at, 16) == 0 and k == 'R_X86_64_64'
        file = datum(obj, file_sym)
        assert len(file) == 1+struct.unpack_from('<Q', loc, 8)[0] and file.endswith(b'\0')
        print(kind, loc.hex(), file)
        if tag == 2:
            assert file[:-1] != path and loc != record and struct.unpack_from('<II', loc, 16) == (976, 63)
            continue
        assert loc == record and file[:-1] == path and bodies[0] == bodies[1]

        def resolve(k, name):
            if k == 'R_X86_64_PC32':
                return {message: 0x458e10, location: 0x6496020}[name]
            if name.endswith('13expect_failed'):
                assert k == 'R_X86_64_GOTPCREL'
                return 0x64df770
            return tcp.resolve(k, name)

        table = tcp.check(obj, sec, pair, 10, resolve, 0x34d5fc)
        assert table.hex() == 'ffff011000810100008101199c01009a01150000'
        _, _, code = tcp.frame(pair)
        ins = {i.address-pair: i.mnemonic for i in tcp.md.disasm(code, pair)}
        assert [ins[x] for x in (123, 129, 148, 154, 156, 161, 170)] == [
            'call', 'lea', 'call', 'ud2', 'mov', 'call', 'call']
        print('LSDA [129,154) cleanup 156 close 161 resume 170')


with tempfile.TemporaryDirectory(dir='work') as tmp:
    verify(list(tcp.build(Path(tmp))))
