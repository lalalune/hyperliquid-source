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
    print(f'FDE {address:#x} [{start:#x},{start+size:#x}) {size} bytes')
    return body, ins


def rip(x):
    return x.address + x.size + x.operands[-1].mem.disp


def show(x):
    print(f'{x.address:x} {x.bytes.hex():18} {x.mnemonic} {x.op_str}'.rstrip())


def check(target, linked, constant):
    require(constant == struct.pack('<d', 1.0), 'literal')
    require(linked == target, 'code')


EXPECTED_OFFLINE_TXT_EXACT = ['node115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 capstone 5.0.7 pyelftools 0.32', 'FDE 0x103d4b0 [0x63f0080,0x63f00c6) 70 bytes', '63f0080 660f28c8           movapd xmm1, xmm0', '63f0084 89f8               mov eax, edi', '63f0086 f7d8               neg eax', '63f0088 0f48c7             cmovs eax, edi', '63f008b a801               test al, 1', '63f008d 7406               je 0x63f0095', '63f008f 660f28c1           movapd xmm0, xmm1', '63f0093 eb17               jmp 0x63f00ac', '63f0095 f20f1005139206fa   movsd xmm0, qword ptr [rip - 0x5f96ded]', '63f009d eb0d               jmp 0x63f00ac', '63f009f 90                 nop', '63f00a0 f20f59c9           mulsd xmm1, xmm1', '63f00a4 a801               test al, 1', '63f00a6 7404               je 0x63f00ac', '63f00a8 f20f59c1           mulsd xmm0, xmm1', '63f00ac d1e8               shr eax, 1', '63f00ae 75f0               jne 0x63f00a0', '63f00b0 85ff               test edi, edi', '63f00b2 7801               js 0x63f00b5', '63f00b4 c3                 ret', '63f00b5 f20f100df39106fa   movsd xmm1, qword ptr [rip - 0x5f96e0d]', '63f00bd f20f5ec8           divsd xmm1, xmm0', '63f00c1 660f28c1           movapd xmm0, xmm1', '63f00c5 c3                 ret', 'FDE 0xfde194 [0x5c44b40,0x5c44ddd) 669 bytes', '5c44b4e 448b1f             mov r11d, dword ptr [rdi]', '5c44b51 448b4704           mov r8d, dword ptr [rdi + 4]', '5c44b55 4489dd             mov ebp, r11d', '5c44b58 c1ed10             shr ebp, 0x10', '5c44b5b 81e5ff000000       and ebp, 0xff', '5c44b61 7417               je 0x5c44b7a', '5c44ccf 896c2424           mov dword ptr [rsp + 0x24], ebp', '5c44d7f 660f28d3           movapd xmm2, xmm3', '5c44d83 f20f58d0           addsd xmm2, xmm0', '5c44d87 f20f11542408       movsd qword ptr [rsp + 8], xmm2', '5c44d8d f20f1005534681fa   movsd xmm0, qword ptr [rip - 0x57eb9ad]', '5c44d95 8b7c2424           mov edi, dword ptr [rsp + 0x24]', '5c44d99 ff15c1268a00       call qword ptr [rip + 0x8a26c1]', '5c44d9f 660f28c8           movapd xmm1, xmm0', '5c44da3 f20f11442418       movsd qword ptr [rsp + 0x18], xmm0', '5c44da9 f20f10442408       movsd xmm0, qword ptr [rsp + 8]', '5c44daf f20f59c1           mulsd xmm0, xmm1', '5c44db3 ff15d7ca8900       call qword ptr [rip + 0x89cad7]', '5c44db9 f20f5e442418       divsd xmm0, qword ptr [rsp + 0x18]', 'base 0x4593e8=10.0 slot 0x64e7460 R_X86_64_RELATIVE +0x63f0080', 'scale 255 0x1.10cb132c2ff65p+847 single rounding 0x1.10cb132c2ff63p+847', 'rustc 1.95.0 (59807616e 2026-04-14)', 'binary: rustc', 'commit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860', 'commit-date: 2026-04-14', 'host: x86_64-unknown-linux-gnu', 'release: 1.95.0', 'LLVM version: 22.1.2', 'GNU ld (GNU Binutils for Ubuntu) 2.42', 'base 74 660f28c889f8f7d80f48c7a8017406660f28c1eb19f20f100500000000eb0f90f20f59c9a80289c87404f20f59c189c1d1e975ec85ff7801c3f20f100d00000000f20f5ec8660f28c1c3', 'current 70 660f28c889f8f7d80f48c7a8017406660f28c1eb17f20f100500000000eb0d90f20f59c9a8017404f20f59c1d1e875f085ff7801c3f20f100d00000000f20f5ec8660f28c1c3', 'object relocations [(25, 2, -4), (57, 2, -4)]', 'linked 70/70 unmasked 660f28c889f8f7d80f48c7a8017406660f28c1eb17f20f1005139206faeb0d90f20f59c9a8017404f20f59c1d1e875f085ff7801c3f20f100df39106faf20f5ec8660f28c1c3 seed 000000000000f03f', 'rejected code 37', 'rejected code 57', 'rejected literal None']

def offline_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_TXT_EXACT else 'offline.txt'


def main(tmp):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_txt_exact_mismatch(open(_exact_dir / 'offline.txt').read().splitlines()):
        raise AssertionError('offline.txt exact mismatch')
    raw = (ROOT/'artifacts/node/115/hl-node').read_bytes()
    require(hashlib.sha256(raw).hexdigest() == SHA, 'target')
    print('node115', SHA, 'capstone', capstone.__version__, 'pyelftools', elftools.__version__)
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
    print(f'base {base:#x}=10.0 slot {slot:#x} R_X86_64_RELATIVE +{PC:#x}')
    # All eight bits set, so every square contributes, low bit first.
    factor = result = 10.0
    for _ in range(7):
        factor *= factor
        result *= factor
    print('scale 255', result.hex(), 'single rounding', float(10**255).hex())
    require(struct.pack('>d', result).hex() == '74e10cb132c2ff65', 'scale')
    print(run('rustc', '+1.95.0', '-Vv').decode().strip())
    print(run('ld', '--version').decode().splitlines()[0])
    obj = tmp/'leaf.o'
    old = tmp/'lib.rs'
    old.write_bytes(run('git', 'show', BASE+':'+SRC))
    for source in (old, ROOT/SRC):
        run('rustc', '+1.95.0', '--edition=2024', '--crate-type=lib', '-O',
            '-Clink-dead-code', '--emit=obj', source, '-o', obj)
        output = ELFFile(io.BytesIO(obj.read_bytes()))
        code, = [s for s in output.iter_sections()
                 if s.name.startswith('.text.') and 'powi_leaf' in s.name]
        print('base' if source == old else 'current', len(code.data()), code.data().hex())
        if source == old:
            require(len(code.data()) == 74, 'baseline')
    reloc = output.get_section_by_name('.rela'+code.name)
    entries = [(r['r_offset'], r['r_info_type'], r['r_addend']) for r in reloc.iter_relocations()]
    print('object relocations', entries)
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
    print('linked 70/70 unmasked', body.hex(), 'seed', seed.hex())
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
            print('rejected', reason, i)
        else:
            raise ValueError('accepted mutation')


if __name__ == '__main__':
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as directory:
        main(Path(directory))
