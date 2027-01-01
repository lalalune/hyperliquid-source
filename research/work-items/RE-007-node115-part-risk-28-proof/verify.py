"""RE-007 #3916. Run from the repository root. Only reconstructed Rust runs."""
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from struct import unpack_from, pack_into
from subprocess import check_output
from tempfile import TemporaryDirectory
import re

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_JUMP, CS_OP_IMM
from elftools.elf.elffile import ELFFile

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
SRC = Path('src/node115-risk-spot-hold-reserve')
RES, ENTRY, DEFAULT = 0x3bf4b00, 0x3ccabb0, 0x3f16820
FIELDS = [
    (0x49, 4, '4hash17h', 0x4717440),
    (0x92, 4, '4find17h', 0x3ee69c0),
    (0xba, 4, '5entry17h', ENTRY),
    (0xc2, 4, '10or_default17h', DEFAULT),
    (0xf4, 4, '7discard17h', 0x3d08df0),
    (0x118, 2, '.data.rel.ro.', 0x6476660),
    (0x121, 9, 'panic_bounds_check', 0x64df620),
]


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def target():
    with open('artifacts/node/115/hl-node', 'rb') as f:
        require(sha256(f.read()).hexdigest() == SHA, 'digest')
        elf = ELFFile(f)
        hdr = elf.get_section_by_name('.eh_frame_hdr')
        table = hdr.data()
        base = hdr['sh_addr']
        require(table[:4] == bytes.fromhex('011b033b'), 'header')
        frame = elf.get_section_by_name('.eh_frame')
        text = elf.get_section_by_name('.text')

        def read(section, va, size):
            offset = va - section['sh_addr']
            require(0 <= offset <= section['sh_size'] - size, 'range')
            f.seek(section['sh_offset'] + offset)
            return f.read(size)

        def body(va):
            lo, hi = 0, unpack_from('<I', table, 8)[0]
            while lo < hi:
                mid = (lo + hi) // 2
                start, ptr = unpack_from('<ii', table, 12 + mid * 8)
                if start + base == va:
                    break
                if start + base < va:
                    lo = mid + 1
                else:
                    hi = mid
            else:
                raise ValueError('missing unwind entry')
            addr = base + ptr
            length, back, pc, size = unpack_from('<IIiI', read(frame, addr, 16))
            cie = read(frame, addr + 4 - back, 25)
            require(cie[4:8] == bytes(4) and
                    (cie[8:17] == bytes.fromhex('017a5200017810011b') or
                     (cie[8:18] == bytes.fromhex('017a504c520001781007') and cie[24] == 27)), 'CIE')
            require(length >= 12 and addr + 8 + pc == va, 'FDE')
            print(f'FDE {addr:#x} {va:#x}+{size}')
            return read(text, va, size)

        bodies = {va: body(va) for va in (RES, ENTRY, DEFAULT, 0x4717440, 0x3ee69c0,
                  0x3d08df0, 0x45584b0, 0x38837a0, 0x370b970, 0x4546040)}
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    sites = {
        RES: [(0x10, 0x25), (0xa4, 0xe6), (0xf8, 0xfa), (0x10b, 0x115)],
        ENTRY: [(0x1f, 0x42), (0x15d, 0x176), (0x1ae, 0x1b3), (0x20a, 0x235), (0x37c, 0x383)],
        DEFAULT: [(0x6, 0x2a), (0x2a, 0x40), (0x61, 0x66), (0x88, 0xa8), (0xc4, 0xd8)],
    }
    for va, ranges in sites.items():
        ins = {i.address: i for i in md.disasm(bodies[va], va)}
        require(sum(i.size for i in ins.values()) == len(bodies[va]), 'decode')
        for a, i in ins.items():
            if i.group(CS_GRP_JUMP) and i.operands[0].type == CS_OP_IMM:
                require(i.operands[0].imm in ins, 'branch boundary')
            if any(l <= a - va < h for l, h in ranges):
                print(f'{a:x} {i.mnemonic} {i.op_str}'.rstrip())
        for site, dest in {ENTRY: [(0x15d, 0x45584b0), (0x1ae, 0x38837a0)],
                           DEFAULT: [(0x61, 0x370b970), (0xa3, 0x4546040)]}.get(va, []):
            i = ins[va + site]
            require(i.mnemonic == 'call' and i.operands[0].imm == dest, 'helper edge')
    return bodies


def compare(blob, bodies, report=True):
    elf = ELFFile(BytesIO(blob))
    [sec] = [s for s in elf.iter_sections() if s.name.startswith('.text.') and 'spot_try_add_hold' in s.name]
    rel = elf.get_section_by_name('.rela' + sec.name)
    symbols = elf.get_section(rel['sh_link'])
    built, node = sec.data(), bodies[RES]
    require(len(built) == len(node) == 293 and rel.num_relocations() == 7, 'extent')
    if report:
        print('ET_REL', built.hex())
    diff = {i for i, (a, b) in enumerate(zip(built, node)) if a != b}
    fields = set()
    for r, (off, kind, name, dest) in zip(rel.iter_relocations(), FIELDS):
        sym = symbols.get_symbol(r['r_info_sym'])
        section = elf.get_section(sym['st_shndx']) if isinstance(sym['st_shndx'], int) else None
        label = sym.name or section.name
        require((r['r_offset'], r['r_info_type'], r['r_addend']) == (off, kind, -4)
                and name in label, 'relocation')
        if kind == 4:
            require(section.name.startswith('.text.') and built[off-1] == 232, 'direct call')
        require(RES + off + 4 + unpack_from('<i', node, off)[0] == dest, 'target edge')
        fields.update(range(off, off+4))
        if report:
            stable = re.sub(r'[0-9a-f]{32}|(?<=17h)[0-9a-f]{16}', '<hash>', label)
            print(f'+{off:x} type={kind} A=-4 {stable} -> {dest:#x}', end='')
            if kind == 4:
                print(f' helper sizes {section.data_size}/{len(bodies[dest])}', end='')
            print()
    require(diff <= fields and len(diff) == 23, 'raw mismatch')
    if report:
        print('270/293 equal, 0 outside fields, raw differences', ' '.join(f'{i:x}' for i in sorted(diff)))
    return rel['sh_offset'], rel['sh_entsize']


def main():
    print('RE-007 #3916 node115', SHA)
    print(check_output(['rustc', '+1.95.0', '--version'], text=True).strip())
    bodies = target()
    for path in (SRC / 'connected.rs', SRC / 'main.rs', Path('src/node115-base/src/l1_map.rs'), SRC / 'Cargo.lock'):
        print(sha256(path.read_bytes()).hexdigest(), path)
    with TemporaryDirectory(dir='work') as tmp:
        flags = ['--offline', '--locked', '--release', '-j2', '--manifest-path',
                 str(SRC / 'Cargo.toml'), '--target-dir', tmp]
        cargo = ['cargo', '+1.95.0']
        check_output(cargo + ['build', '-q', *flags])
        deps = Path(tmp) / 'release/deps'
        [indexmap] = sorted(deps.glob('libindexmap-*.rlib'))
        rust = ['rustc', '+1.95.0', '--edition=2024', '-Copt-level=3', '-Coverflow-checks=yes',
                '-Ccodegen-units=1', '-Crelocation-model=pie', '--extern', f'indexmap={indexmap}',
                '-L', f'dependency={deps}', str(SRC / 'connected.rs')]
        exe = Path(tmp) / 'tests'
        check_output(rust + ['--test', '-o', exe])
        tests = check_output([exe, '--test-threads=1'], text=True)
        require('7 passed' in tests and '0 failed' in tests, 'tests')
        for line in tests.splitlines():
            if line.startswith('test '):
                print(line.split('; finished')[0])
        obj = Path(tmp) / 'connected.o'
        check_output(rust + ['--emit=obj', '-o', obj])
        blob = bytearray(obj.read_bytes())
        start, stride = compare(blob, bodies)
        # Corrupt only the entry call's Elf64_Rela addend in memory.
        pack_into('<q', blob, start + 2 * stride + 16, -3)
        try:
            compare(blob, bodies, False)
        except ValueError as e:
            require(str(e) == 'relocation', 'wrong rejection')
            print('PASS rejected corrupt entry RELA addend -3')
        else:
            raise ValueError('accepted bad relocation')


if __name__ == '__main__':
    main()
