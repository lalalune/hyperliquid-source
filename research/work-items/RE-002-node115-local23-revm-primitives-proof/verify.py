"""RE-002 #3929. Read-only ELF and source comparison, no target execution."""
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import re
from struct import iter_unpack

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

NODE = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
VENDOR = Path('src/node115-db/vendor/revm-primitives-41.0.0')
MD = Cs(CS_ARCH_X86, CS_MODE_64)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def source():
    names = ['Cargo.toml', 'src/hardfork.rs', 'src/eip170.rs', 'src/eip3860.rs',
             'src/eip7907.rs', 'src/eip7954.rs']
    files = [(VENDOR / name).read_bytes() for name in names]
    digest = sha256(b''.join(files)).hexdigest()
    require(digest == '6b57e4ed9b4324916a0ccf44b291a4902b7299974ed243dbbc05e678dcb521eb',
            'vendor inputs')
    cargo, forks, code, init, alternate, large = [f.decode() for f in files]
    require('name = "revm-primitives"\nversion = "41.0.0"' in cargo, 'package')
    enum = forks.split('pub enum SpecId {')[1].split('}')[0]
    ids = re.findall(r'^    ([A-Z_]+)(?: = 0)?,', enum, re.M)
    require('#[repr(u8)]' in forks and 'self as u8 >= other as u8' in forks, 'spec')
    require('MAX_INITCODE_SIZE: usize = 2 * eip170::MAX_CODE_SIZE;' in init, '3860')

    def value(text, name):
        return int(re.search(name + r': usize = (0x[0-9a-fA-F]+);', text)[1], 16)

    low = 2 * value(code, 'MAX_CODE_SIZE')
    high = value(large, 'MAX_INITCODE_SIZE')
    other = value(alternate, 'MAX_INITCODE_SIZE')
    print('vendor', digest, 'Shanghai', ids.index('SHANGHAI'), 'Amsterdam',
          ids.index('AMSTERDAM'), '3860/7954/7907', low, high, other)
    return ids.index('SHANGHAI'), ids.index('AMSTERDAM'), low, high, other


def check(body, start, opcode, limits):
    shanghai, amsterdam, low, high, other = limits
    ins = {a: (size, m + ' ' + op) for a, size, m, op in MD.disasm_lite(body, start)}

    def block(addr, *lines):
        for line in lines:
            size, actual = ins[addr]
            require(actual == line, f'{addr:#x} expected {line}, got {actual}')
            addr += size
        return addr

    if opcode == 0xf0:
        block(0x4f07afe, 'mov r14, rdi')
        spec = 'byte ptr [r14 + 0x1a9]'
        gate, zero, skip = 0x4f07b8b, 0x4f07bb8, 0x4f07c27
        second, default, charge, reject = 0x4f07bc3, 0x4f07f11, 0x4f07be9, 0x4f07f2f
    else:
        block(0x4f07481, 'movzx r9d, byte ptr [rdi + 0x1a9]')
        spec = 'r9b'
        gate, zero, skip = 0x4f07524, 0x4f0754d, 0x4f075c7
        second, default, charge, reject = 0x4f07563, 0x4f07946, 0x4f07589, 0x4f07964

    end = block(gate, 'test r15, r15', f'je {zero:#x}', f'cmp {spec}, {shanghai-1}',
                f'jbe {skip:#x}', 'cmp byte ptr [rsi + 0x210], 0', f'je {second:#x}',
                'mov rax, qword ptr [rsi + 0x218]', 'cmp r15, rax',
                f'jbe {charge:#x}', f'jmp {reject:#x}')
    require(end == zero, 'zero length destination')
    end = block(second, 'cmp qword ptr [rsi + 0x200], 1', f'jne {default:#x}',
                'mov rax, qword ptr [rsi + 0x208]', 'test rax, rax', f'js {charge:#x}',
                'add rax, rax', 'cmp r15, rax', f'ja {reject:#x}')
    require(end == charge, 'doubled limit fallthrough')
    delta = high - low
    shift = delta.bit_length() - 1
    require(delta == 1 << shift and high != other, 'default split')
    end = block(default, 'xor eax, eax', f'cmp byte ptr [rsi + 0x268], {amsterdam:#x}',
                'setae al', f'shl eax, {shift:#x}', f'add rax, {low:#x}',
                'cmp r15, rax', f'jbe {charge:#x}')
    require(end == reject, 'default rejection fallthrough')
    block(reject, 'mov al, 0x35')
    block(charge, 'mov rdx, qword ptr [rsi + 0x250]', 'mov rax, r15', 'shr rax, 5',
          'mov r9d, r15d', 'and r9d, 0x1f', 'cmp r9, 1', 'sbb rax, -1',
          'mul qword ptr [rdx + 0x60]')
    return gate, second, default, charge, reject


def main():
    data = Path('artifacts/node/115/hl-node').read_bytes()
    require(sha256(data).hexdigest() == NODE, 'node digest')
    print('node115', NODE)
    limits = source()
    elf = ELFFile(BytesIO(data))
    text = elf.get_section_by_name('.text')
    rel = list(iter_unpack('<QQq', elf.get_section_by_name('.rela.dyn').data()))
    rows = json.loads(Path('research/byte-windows/dep-vendored-revm-create.json').read_bytes())
    for opcode, start in [(0xf0, 0x4f07ae0), (0xf5, 0x4f07460)]:
        slot = 0x649eea0 + 8 * opcode
        require([(a, t) for a, t, dest in rel if dest == start] == [(slot, 8)], 'slot')
        row, = [r for r in rows['windows'] if r['start'] == start]
        src = row['source']
        n = row['end'] - start
        off = text['sh_offset'] + start - text['sh_addr']
        body = data[off:off+n]
        obj = Path(src['path']).read_bytes()[src['offset']:src['offset']+n]
        require(len(obj) == n == src['length'], 'extent')
        for label, raw, expected in [('node', body, row['target_body_sha256']),
                                     ('build', obj, src['body_sha256'])]:
            require(sha256(raw).hexdigest() == expected, label)
            print(hex(start), label, expected)
        diff = [i for i in range(n) if body[i] != obj[i]]
        gate, second, default, charge, reject = check(body, start, opcode, limits)
        require(body[default-start:reject-start+2] == obj[default-start:reject-start+2],
                'compiled default')
        print(f'op={opcode:#x} relative={slot:#x} raw_diff={len(diff)}/{n} '
              f'gate={gate:#x} double={second:#x} default={default:#x} '
              f'charge={charge:#x} reject={reject:#x}')
        print('default through status, raw equal', body[default-start:reject-start+2].hex())
        for addr, old, new in [(default+8, 14, 13), (default+25, 0x86, 0x82)]:
            bad = bytearray(body)
            require(bad[addr-start] == old, 'control offset')
            bad[addr-start] = new
            try:
                check(bytes(bad), start, opcode, limits)
            except ValueError as error:
                print(f'rejected {addr:#x} {old:02x}->{new:02x}', error)
            else:
                raise ValueError('accepted corruption')


if __name__ == '__main__':
    main()
