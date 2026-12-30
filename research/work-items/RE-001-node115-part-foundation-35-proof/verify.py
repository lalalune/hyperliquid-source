"""Offline RE-001 #3906. Only rustc and ld operate on the project source."""
import hashlib
import io
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone
import elftools
from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[3]
SRC = 'src/node115-f64-powi-leaf/lib.rs'
BASE = 'a8a597a5cd2e3aaf821bf7a9f781c8ba301a7277'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PC, ONE = 0x63f0080, 0x4592b0
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True


def run(*args):
    return subprocess.check_output(args, cwd=ROOT)


def require(ok, why):
    if not ok:
        raise ValueError(why)


def fde(elf, address, start, size):
    frame = elf.get_section_by_name('.eh_frame')
    data = frame.data()
    i = address - frame['sh_addr']
    _, back, offset, length = struct.unpack_from('<IIiI', data, i)
    cie = i + 4 - back
    # zR with DW_EH_PE_pcrel | DW_EH_PE_sdata4.
    require(data[cie+4:cie+17] == bytes.fromhex('00000000017a5200017810011b'), 'CIE')
    require((address+8+offset, length) == (start, size), 'FDE')
    text = elf.get_section_by_name('.text')
    pos = start - text['sh_addr']
    body = text.data()[pos:pos+size]
    ins = {x.address: x for x in md.disasm(body, start)}
    require(sum(x.size for x in ins.values()) == size, 'decode')
    print(f'FDE {address:#x} [{start:#x},{start+size:#x}) {size} bytes', flush=True)
    return body, ins


def rip(x):
    return x.address + x.size + x.operands[-1].mem.disp


def show(x):
    print(f'{x.address:x} {x.bytes.hex():18} {x.mnemonic} {x.op_str}'.rstrip(), flush=True)


def check(target, linked, constant):
    require(constant == struct.pack('<d', 1.0), 'literal')
    require(linked == target, 'code')


def main(tmp):
    raw = (ROOT/'artifacts/node/115/hl-node').read_bytes()
    require(hashlib.sha256(raw).hexdigest() == SHA, 'target')
    print('node115', SHA, 'capstone', capstone.__version__, 'pyelftools', elftools.__version__, flush=True)
    elf = ELFFile(io.BytesIO(raw))
    target, leaf = fde(elf, 0x103d4b0, PC, 70)
    for x in leaf.values():
        show(x)
        require(x.mnemonic != 'call', 'unexpected call')
        if x.group(capstone.CS_GRP_JUMP):
            require(x.operands[0].imm in leaf, 'branch')
    require([rip(x) for x in leaf.values() if x.mnemonic == 'movsd'] == [ONE, ONE], 'seed')
    _, caller = fde(elf, 0xfde194, 0x5c44b40, 669)
    for a, x in caller.items():
        if (0x5c44b4e <= a <= 0x5c44b61 or a == 0x5c44ccf or
                0x5c44d7f <= a <= 0x5c44db9):
            show(x)
    rod = elf.get_section_by_name('.rodata')

    def literal(va):
        pos = va - rod['sh_addr']
        return rod.data()[pos:pos+8]

    base = rip(caller[0x5c44d8d])
    require(literal(base) == struct.pack('<d', 10.0), 'decimal')
    call = caller[0x5c44d99]
    slot = rip(call)
    require(call.mnemonic == 'call' and slot == 0x64e7460, 'slot')
    rel = struct.iter_unpack('<QQq', elf.get_section_by_name('.rela.dyn').data())
    require([(info, val) for addr, info, val in rel if addr == slot] == [(8, PC)], 'xref')
    print(f'base {base:#x}=10.0 slot {slot:#x} R_X86_64_RELATIVE +{PC:#x}', flush=True)
    # All eight bits set, so every square contributes, low bit first.
    factor = result = 10.0
    for _ in range(7):
        factor *= factor
        result *= factor
    print('scale 255', result.hex(), 'single rounding', float(10**255).hex(), flush=True)
    require(struct.pack('>d', result).hex() == '74e10cb132c2ff65', 'scale')
    print(run('rustc', '+1.95.0', '-Vv').decode().strip(), flush=True)
    print(run('ld', '--version').decode().splitlines()[0], flush=True)
    obj = tmp/'leaf.o'
    old = tmp/'lib.rs'
    old.write_bytes(run('git', 'show', BASE+':'+SRC))
    for source in (old, ROOT/SRC):
        run('rustc', '+1.95.0', '--edition=2024', '--crate-type=lib', '-O',
            '-Clink-dead-code', '--emit=obj', source, '-o', obj)
        output = ELFFile(io.BytesIO(obj.read_bytes()))
        code, = [s for s in output.iter_sections()
                 if s.name.startswith('.text.') and 'powi_leaf' in s.name]
        print('base' if source == old else 'current', len(code.data()), code.data().hex(), flush=True)
        if source == old:
            require(len(code.data()) == 74, 'baseline')
    reloc = output.get_section_by_name('.rela'+code.name)
    entries = [(r['r_offset'], r['r_info_type'], r['r_addend']) for r in reloc.iter_relocations()]
    print('object relocations', entries, flush=True)
    require(entries == [(25, 2, -4), (57, 2, -4)], 'PC32')
    script = tmp/'layout.ld'
    script.write_text('SECTIONS { .rodata 0x4592b0 : { *(.rodata*) } '
                      '.text 0x63f0080 : { *(.text*) } }')
    out = tmp/'linked'
    run('ld', '-T', script, obj, '-o', out)
    linked = ELFFile(io.BytesIO(out.read_bytes()))
    body = linked.get_section_by_name('.text').data()
    seed = linked.get_section_by_name('.rodata').data()
    check(target, body, seed)
    require(seed == literal(ONE), 'target literal')
    print('linked 70/70 unmasked', body.hex(), 'seed', seed.hex(), flush=True)
    for i, reason in ((0x25, 'code'), (0x39, 'code'), (None, 'literal')):
        bad, data = bytearray(target), bytearray(seed)
        if i is None:
            data[0] ^= 1
        else:
            bad[i] ^= 1
        try:
            check(bad, body, data)
        except ValueError as error:
            require(str(error) == reason, 'wrong rejection')
            print('rejected', reason, i, flush=True)
        else:
            raise ValueError('accepted mutation')


if __name__ == '__main__':
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as directory:
        main(Path(directory))
