"""Offline structural checks plus a separate arithmetic oracle for the Rust crate."""
from hashlib import sha256
from pathlib import Path
from struct import unpack
from subprocess import check_output, run
from tempfile import TemporaryDirectory

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SRC = ROOT / 'src/node115-bole-record-bound/lib.rs'
PIN = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
FRAMES = [(0xd87d80, 0x2c80670, 973), (0x12a5df8, 0x449bd50, 470),
          (0xe9da5c, 0x434f580, 220)]
SLOTS = {0x2c809b1: (0x64e7f30, 0x449bd50), 0x449bd8f: (0x64e4ef0, 0x434f580),
         0x449bf09: (0x64df620, 0x1680cbf), 0x434f641: (0x64df830, 0x1680c10),
         0x434f656: (0x64df830, 0x1680c10)}
RANGES = [(0x2c808ab, 0x2c808b3), (0x2c80984, 0x2c809b7),
          (0x449bd50, 0x449bdd9), (0x449beff, 0x449bf11), (0x434f580, 0x434f65c)]


def require(ok, where):
    if not ok:
        raise ValueError(where)


def load():
    decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    decoder.detail = True
    ins = {}
    with (ROOT / 'artifacts/node/115/hl-node').open('rb') as f:
        require(sha256(f.read()).hexdigest() == PIN, 'digest')
        elf = ELFFile(f)
        for addr, start, size in FRAMES:
            f.seek(next(elf.address_offsets(addr)))
            length, back, offset, extent = unpack('<IIiI', f.read(16))
            require(length >= 12 and addr + 4 - back in (0xca6ed8, 0x103d604)
                    and (addr + 8 + offset, extent) == (start, size), hex(addr))
            f.seek(next(elf.address_offsets(start)))
            body = list(decoder.disasm(f.read(size), start))
            require(sum(i.size for i in body) == size, hex(start))
            ins.update((i.address, i) for i in body)
            print(f'FDE {addr:#x} start={start:#x} bytes={size} instructions={len(body)}')
        rel = {r['r_offset']: r['r_addend'] for r in
               elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_info_type'] == 8}
    for site, (slot, dest) in SLOTS.items():
        i = ins[site]
        require(i.mnemonic == 'call' and i.operands[0].mem.base == cs.x86.X86_REG_RIP
                and site + i.size + i.disp == slot and rel[slot] == dest, hex(site))
        print(f'{site:#x} -> {slot:#x} -> {dest:#x}')
    for i in ins.values():
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
            require(i.operands[0].imm in ins, hex(i.address))
    for a, i in ins.items():
        if 0x2c808b3 <= a < 0x2c809b1:
            require(i.mnemonic != 'call' and not i.group(cs.CS_GRP_JUMP)
                    and all(not i.reg_name(r).startswith('r8') for r in i.regs_access()[1]),
                    'factor handoff')
    return ins, decoder


def fields(ins):
    for addr, expected in [(0x449bd84, 5), (0x434f58f, 344), (0x434f5cf, 10),
                           (0x434f5dd, 100), (0x434f5ef, 10000),
                           (0x434f604, 100000000), (0x434f619, 10**16)]:
        require(ins[addr].operands[-1].imm == expected, hex(addr))
    for addr, expected in [(0x434f596, 73), (0x434f59b, 72)]:
        require(ins[addr].disp == expected, hex(addr))
    for addr, kind, target in [(0x449bd6d, 'jae', 0x449beff), (0x434f585, 'jae', 0x434f64f),
                               (0x434f59f, 'jb', 0x434f63a), (0x434f629, 'jo', 0x434f63a)]:
        require(ins[addr].mnemonic == kind and ins[addr].operands[0].imm == target, hex(addr))
    return ins[0x449bd98].operands[-1].imm


def main():
    rust = ['rustc', '+1.95.0']
    print(PIN, 'capstone', cs.__version__, 'pyelftools', elftools.__version__)
    print(check_output(rust + ['--version'], text=True).strip(), sha256(SRC.read_bytes()).hexdigest())
    ins, decoder = load()
    cap = fields(ins)
    listing = ''.join(f'{a:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip() + '\n'
                      for a, i in ins.items() if any(lo <= a < hi for lo, hi in RANGES))
    require(listing == (HERE / 'disasm.txt').read_text(), 'disassembly')
    for addr, pos, xor in [(0x434f596, -1, 1), (0x434f629, 0, 1), (0x449bd84, -1, 1)]:
        data = bytearray(ins[addr].bytes)
        data[pos] ^= xor
        changed = next(decoder.disasm(bytes(data), addr))
        try:
            fields({**ins, addr: changed})
        except ValueError as error:
            require(str(error) == hex(addr), 'wrong rejection')
            print('rejected', hex(addr), changed.mnemonic, changed.op_str)
        else:
            raise ValueError('corruption accepted')
    with TemporaryDirectory(dir=ROOT / 'work') as d:
        lib = Path(d) / 'libnode115_bole_record_bound.rlib'
        exe = Path(d) / 'oracle'
        flags = rust + ['--edition=2024', '-O']
        run(flags + ['--crate-name=node115_bole_record_bound', '--crate-type=rlib',
                     SRC, '-o', lib], check=True)
        run(flags + [HERE / 'oracle.rs', '--extern', f'node115_bole_record_bound={lib}',
                     '-o', exe], check=True)
        print(check_output([exe, str(cap)], text=True).strip())


if __name__ == '__main__':
    main()
