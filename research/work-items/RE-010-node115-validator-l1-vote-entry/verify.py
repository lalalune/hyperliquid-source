"""RE-010 #3924. Compare the three #115 validator_l1_vote entries with l1vote.rs.

Static only: the node is read as bytes. Prints verify.log; exits non-zero when
any observation or the recorded residual changes.
"""
import io
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import digest, require  # noqa: E402
import unwind_compare_115 as unwind  # noqa: E402

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
HARNESS = HERE.parent / 'RE-010-node115-action-dispatch-logic-byte-matches/harness'
FLAGS = ('--crate-type bin --edition 2021 --emit=obj -Copt-level=3 -Coverflow-checks=yes '
         '-Ccodegen-units=16 -Clto=thin --crate-name probe').split()
SYMBOL = r'_ZN5probe17validator_l1_vote17h[a-f0-9]{16}E'
SIZE = 1071
# role: handler, wrapper (start, size), outcome clone, path-specific apply
PATHS = {
    'central': (0x285c300, (0x2c13570, 1087), 0x2938c20, 0x2bef7b0),
    'timed': (0x50a4f80, (0x5538080, 1898), 0x510e650, 0x54cbc70),
    'recording': (0x50a53b0, (0x55309b0, 1898), 0x510e650, 0x54cc2e0),
}
SLOTS = {0x64e4e58: 0x4308890, 0x64df480: 0x6355830, 0x64df498: 0x141e264}
IMPORT_SLOT = 0x64df508  # memcpy
TABLES = ([0x70, 0x48, 0x8a, 0x103, 0x70, 0x48, 0x48],
          [0x18a, 0x58, 0xb5, 0x133, 0x13c, 0x11e, 0x58])
# Bytes that differ outside relocation fields: the frame immediate and the
# apply-result slot (#115 [rsp+0xd0], probe [rsp+0x130]).
RESIDUAL = [13, 893, 894, 914, 915, 922, 923, 946, 958, 970, 982, 983, 990, 991, 998, 999,
            1006, 1042]
PREDICATE_CONTROL = [119, 121, 129, 131]
DG_LE = """                if s.len() <= 100 {
                    if s.len() <= 20 {
                    } else {
                        return Err(Error::NameLength);
                    }
                } else {
                    return Err(Error::TooLong(s));
                }
"""
DG_GT = """                if s.len() > 100 {
                    return Err(Error::TooLong(s));
                }
                if s.len() > 20 {
                    return Err(Error::NameLength);
                }
"""
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True


def dependencies():
    work = ROOT / 'work' / 'sub-spot-harness'
    subprocess.run(['cargo', '+1.95.0', 'build', '--offline', '--locked', '--release', '-j4',
                    '-p', 'ad_val_ref', '--target-dir', work], cwd=HARNESS, check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    deps = work / 'release/deps'
    lib, = deps.glob('libtikv_jemallocator-*.rlib')
    return [f'-Ldependency={deps}', '--extern', f'tikv_jemallocator={lib}']


def build(deps, src):
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as folder:
        Path(folder, 'l1vote.rs').write_text(src)
        subprocess.run(['rustc', '+1.95.0', *deps, 'l1vote.rs', *FLAGS], cwd=folder, check=True)
        objs = [ELFFile(io.BytesIO(p.read_bytes())) for p in Path(folder).glob('probe.probe.*.rcgu.o')]
    (elf, sym), = [(o, s) for o in objs for s in o.get_section_by_name('.symtab').iter_symbols()
                   if re.fullmatch(SYMBOL, s.name) and s['st_info']['type'] == 'STT_FUNC']
    sec = elf.get_section(sym['st_shndx'])
    require((sym['st_value'], sym['st_size'], sec.data_size) == (0, SIZE, SIZE), 'probe extent')
    rela = elf.get_section_by_name('.rela' + sec.name)
    fields = []
    for r in rela.iter_relocations():
        s = elf.get_section(rela['sh_link']).get_symbol(r['r_info_sym'])
        name = s.name or elf.get_section(s['st_shndx']).name
        # The second table follows the first by 28 bytes, as 0x5f7a38 follows 0x5f7a1c.
        want = 24 if (r['r_info_type'] == 2 and fields and fields[-1][1] == 2) else -4
        require(r['r_addend'] == want and sec.data()[r['r_offset']:r['r_offset'] + 4] == bytes(4),
                'field')
        fields.append((r['r_offset'], r['r_info_type'], r['r_addend'], re.sub(r'17h[0-9a-f]{16}E', '', name)))
    return sec.data(), fields


def rodata(elf, raw, va, n):
    for s in elf.iter_sections():
        a = s['sh_addr']
        if a and a <= va < a + s['sh_size'] and s['sh_type'] != 'SHT_NOBITS':
            off = s['sh_offset'] + va - a
            return s.name, raw[off:off + n]
    raise ValueError(f'{va:#x} unmapped')


def observe(image, elf, role, start, wrapper, clone, apply):
    require(image.fdes[start]['end'] == start + SIZE, 'FDE')
    body = image.body(start, SIZE)
    insns = list(MD.disasm(body, start))
    require(sum(i.size for i in insns) == SIZE and len(insns) == 239, 'decode')
    w0, wn = wrapper
    require(image.fdes[w0]['end'] == w0 + wn, 'wrapper FDE')
    sites = [i.address for i in MD.disasm(image.body(w0, wn), w0)
             if i.mnemonic == 'call' and i.op_str == hex(start)]
    require(len(sites) == 1, 'one caller site')
    direct, got, leas = [], [], []
    for i in insns:
        for op in i.operands:
            if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
                dest = i.address + i.size + op.mem.disp
                (got if i.mnemonic == 'call' else leas).append(dest)
        if i.mnemonic == 'call' and i.operands[0].type == capstone.x86.X86_OP_IMM:
            direct.append(i.operands[0].imm)
    require(direct == [clone, apply], 'direct callees')
    require(all(d in image.fdes for d in direct), 'callee FDEs')
    for d in got:
        require(d == IMPORT_SLOT or image.slots[d] == hex(SLOTS[d]), 'GOT slot')
    require(len(leas) == 2, 'two tables')
    for base, want in zip(leas, TABLES, strict=True):
        name, raw = rodata(elf, image.data, base, 28)
        got_off = [base + struct.unpack_from('<i', raw, 4 * k)[0] - start for k in range(7)]
        require(name == '.rodata' and got_off == want, 'jump table')
    print(f'{role} {start:#x}+{SIZE} caller {sites[0]:#x} callees {clone:#x} {apply:#x} '
          f'tables {leas[0]:#x} {leas[1]:#x} got {len(got)} sha256 {digest(body)[:16]}')
    return body


def residual(probe, fields, target):
    mask = {o + k for o, *_ in fields for k in range(4)}
    return [i for i in range(SIZE) if probe[i] != target[i] and i not in mask]


def main():
    image = unwind.load_target()
    require(digest(image.data) == SHA, 'node identity')
    elf = ELFFile(io.BytesIO(image.data))
    print(HERE.name, 'node115', SHA)
    print(subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip(),
          'capstone', capstone.__version__)
    targets = {role: observe(image, elf, role, *row) for role, row in PATHS.items()}
    deps = dependencies()
    src = (HERE / 'l1vote.rs').read_text()
    probe, fields = build(deps, src)
    require(build(deps, src) == (probe, fields), 'repeat build')
    print('probe', SIZE, 'B sha256', digest(probe)[:16], 'fields', len(fields))
    for off, kind, add, name in fields:
        print(f'  field {off:#05x} type {kind} addend {add} {name[:60]}')
    for role, target in targets.items():
        r = residual(probe, fields, target)
        require(r == RESIDUAL, f'{role} residual {r}')
        print(f'{role}: {SIZE - len(r)}/{SIZE} bytes equal outside {len(fields)} fields; residual {len(r)} B')
    ti = {i.address: i for i in MD.disasm(targets['central'], 0)}
    pi = {i.address: i for i in MD.disasm(probe, 0)}
    starts = sorted({max(a for a in ti if a <= o) for o in RESIDUAL})
    for a in starts:
        t, p = ti[a], pi[a]
        require(t.size == p.size and 'rsp' in t.op_str, 'frame operand')
        print(f'  +{a:#05x} {t.mnemonic} {t.op_str} | {p.op_str}')
    # Control: the D/G arm in `>` form adds exactly the four comparison bytes.
    require(src.count(DG_LE) == 1, 'D/G form')
    alt, alt_fields = build(deps, src.replace(DG_LE, DG_GT))
    extra = residual(alt, alt_fields, targets['central'])
    require(extra == sorted(RESIDUAL + PREDICATE_CONTROL), f'predicate control {extra}')
    print('control D/G `>` form: residual grows by', [hex(o) for o in PREDICATE_CONTROL])
    # Control: one changed target byte outside the fields and residual is detected.
    for o in (0x0, 0x2c, 0x3a4, 0x426):
        bad = targets['central'][:o] + bytes([targets['central'][o] ^ 1]) + targets['central'][o + 1:]
        require(residual(probe, fields, bad) != RESIDUAL, 'byte control')
    print('control: 4 flipped target bytes change the residual')


if __name__ == '__main__':
    main()
