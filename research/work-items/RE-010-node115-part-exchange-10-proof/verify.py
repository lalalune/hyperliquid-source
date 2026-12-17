"""Offline RE-010 #3919. Decode ELF bytes as data and run only the Rust probe."""
from hashlib import sha256
from pathlib import Path
from struct import iter_unpack, pack, unpack
from subprocess import check_output, check_call
from tempfile import TemporaryDirectory

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SRC = ROOT / 'src/node115-modify-window-admission/lib.rs'
TARGET = ROOT / 'artifacts/node/115/hl-node'
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BASE = 0x5591630
DEC = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
DEC.detail = True


def require(ok, detail):
    if not ok:
        raise ValueError(detail)


def read_target():
    with TARGET.open('rb') as f:
        digest = sha256()
        for chunk in iter(lambda: f.read(1048576), b''):
            digest.update(chunk)
        require(digest.hexdigest() == DIGEST, 'wrong node')
        print('RE-010 #3919 Linux x86-64 #115', DIGEST)
        elf = ELFFile(f)

        def read(section, va, size):
            sec = elf.get_section_by_name(section)
            off = va - sec['sh_addr']
            require(0 <= off <= sec['sh_size'] - size, section)
            f.seek(sec['sh_offset'] + off)
            return f.read(size)

        # These .eh_frame entries have pcrel signed dword initial locations.
        for addr, cie, start, size in [
            (0x1359758, 0x103d604, 0x555f0d0, 7297),
            (0x135b08c, 0x103d604, BASE, 1699),
            (0xe89934, 0xca6ed8, 0x420bdc0, 491),
        ]:
            length, back, rel, span = unpack('<IIiI', read('.eh_frame', addr, 16))
            require(length >= 12 and addr+4-back == cie and
                    (addr+8+rel, span) == (start, size), hex(addr))
            print(f'FDE {addr:#x} [{start:#x},{start+size:#x}) {span}')
        rela = elf.get_section_by_name('.rela.dyn').data()
        for slot, target in [(0x64e5130, 0x420bdc0), (0x64e7b20, 0x446b370)]:
            require((slot, 8, target) in iter_unpack('<QQq', rela), hex(slot))
            print(f'RELATIVE {slot:#x} -> {target:#x}')
        caller = list(DEC.disasm(read('.text', 0x555f0d0, 7297), 0x555f0d0))
        call = next(i for i in caller if i.address == 0x555fc0a)
        require((call.mnemonic, call.op_str) == ('call', hex(BASE)), 'caller')
        print(hex(call.address), call.bytes.hex(), call.mnemonic, call.op_str)
        return read('.text', BASE, 1699)


def decode(data):
    ins = {i.address: i for i in DEC.disasm(data, BASE)}
    require(sum(i.size for i in ins.values()) == 1699, 'decode gap')
    lines = []
    for a, i in ins.items():
        if i.group(cs.CS_GRP_JUMP):
            require(i.operands[0].type == cs.CS_OP_IMM and
                    i.operands[0].imm in ins, f'bad edge {a:x}')
        if a < 0x559187b or 0x55918d1 <= a < 0x559196b or 0x55919d7 <= a < 0x5591a57:
            lines.append(f'{a:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip())
    snapshot = '\n'.join(lines) + '\n'
    if snapshot != (HERE / 'selected.asm').read_text():
        raise ValueError('selected disassembly mismatch')
    return ins


def expected(ins):
    # Static truth table over the pinned branch predicates. The unusual
    # second jump at 18d1 still consumes the flags from cmp at 183f.
    def edge(pc, taken):
        i = ins[pc]
        return i.operands[0].imm if taken else pc + i.size

    stops = {0x5591849: b'D', 0x55916ba: b'W', 0x559190d: b'T'}
    result = bytearray()
    for c in range(256):
        for bits in range(64):
            for word in (0x100000001, 2, 0x80000000):
                branches = {
                    0x559169c: (0x55916a0, c != 4),
                    0x55916a6: (0x55916b4, bits & 1),
                    0x559182f: (0x559183d, bits & 2),
                    0x559183f: (0x5591843, c >= 2),
                    0x55918d1: (0x55918d1, c != 2),
                    0x55918d7: (0x55918e2, (word & 0xffffffff) < 2),
                    0x55918e8: (0x55918f9, (((bits >> 2) ^ 1) | (bits >> 4)) & 1),
                    0x55918ff: (0x5591907, bits < 32),
                }
                pc = 0x559169c
                while pc not in stops:
                    pc = edge(*branches[pc])
                result.extend(stops[pc])
    print('routes', {chr(k): result.count(k) for k in b'DWT'})
    for flag in range(256):
        result.append(edge(0x55919fa, flag != 1) == 0x5591a00)
    top = (1 << 64) - 1
    for mask in range(4):
        admitted = edge(0x5591747, mask == 0) == 0x559174d
        for entry in (0, top-1, top):
            for state in (0, top-1, top):
                def after(x):
                    if not admitted:
                        return x
                    inc = (x + 1) & top
                    return inc if inc else top  # inc sets ZF, cmove selects -1
                result.extend(pack('<BQQQQ', admitted, after(entry), after(state), 1, 1))
    return result


def main():
    print('capstone', cs.__version__, 'pyelftools', elftools.__version__)
    data = read_target()
    ins = decode(data)
    print(len(ins), 'instructions, local jump targets checked')
    for address in (0x55918d2, 0x559175d):
        changed = bytearray(data)
        changed[address-BASE] ^= 1
        try:
            decode(bytes(changed))
        except ValueError as err:
            require(str(err) == 'selected disassembly mismatch', err)
            print(f'bit flip {address:#x} rejected: {err}')
        else:
            raise ValueError('mutation accepted')
    oracle = expected(ins)
    rust = ['rustc', '+1.95.0', '--edition=2021', '-O']
    with TemporaryDirectory(dir=ROOT / 'work') as tmp:
        lib = Path(tmp) / 'libnode115_modify_window_admission.rlib'
        exe = Path(tmp) / 'probe'
        check_call(rust + ['--crate-name', 'node115_modify_window_admission',
                           '--crate-type=rlib', SRC, '-o', lib])
        check_call(rust + [HERE / 'probe.rs', '--extern',
                           f'node115_modify_window_admission={lib}', '-o', exe])
        actual = check_output([exe])
    require(len(actual) == len(oracle), 'probe length')
    for offset, (got, want) in enumerate(zip(actual, oracle)):
        require(got == want, f'probe byte {offset}: {got} != {want}')
    print('PASS 49152 routes, 256 reloaded flags, 36 admission states', sha256(actual).hexdigest())


if __name__ == '__main__':
    main()
