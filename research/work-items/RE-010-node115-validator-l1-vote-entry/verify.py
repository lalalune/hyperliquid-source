"""RE-010 #3924. Compare the three #115 validator_l1_vote entries with l1vote.rs.

Static only: the node is read as bytes. Prints verify.log; exits non-zero when
any observation or the recorded residual changes.
"""
import bisect
import io
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import capstone
import numpy as np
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
# role: handler, outcome clone, path-specific apply,
#   direct route (dispatcher FDE, jump table, tag-0x9b arm, call site),
#   wrapper route (dispatcher FDE, jump table, tag-0x9b arm, wrapper FDE, call site,
#   the two guard callees whose result word must be 0x1a2)
PATHS = {
    'central': (0x285c300, 0x2938c20, 0x2bef7b0,
                (0x2bdbaa0, 0x60a360, 0x2bdc46a, 0x2bdc48d),
                (0x2bda7c0, 0x609f00, 0x2bdadf8, 0x2c13570, 0x2c13877, (0x2c202b0, 0x2c206b0))),
    'timed': (0x50a4f80, 0x510e650, 0x54cbc70,
              (0x55f99b0, 0x927b08, 0x55fa366, 0x55fa389),
              (0x54a3a00, 0x92688c, 0x54a4038, 0x5538080, 0x5538697, (0x5551140, 0x5551540))),
    'recording': (0x50a53b0, 0x510e650, 0x54cc2e0,
                  (0x55faa80, 0x927c78, 0x55fb436, 0x55fb459),
                  (0x54a2f90, 0x92671c, 0x54a35c8, 0x55309b0, 0x5530fc7, (0x5551140, 0x5551920))),
}
# Both dispatchers index a rel32 table with [action] - 0x86 (0x14 below 0x86).
TAG = 0x9b
HEAD = ['sub rax, 0x86', 'mov ecx, 0x14', 'cmovae rcx, rax', 'lea rax, [rip + TABLE]',
        'movsxd rcx, dword ptr [rax + rcx*4]', 'add rcx, rax', 'jmp rcx']
# Tag-0x9b arms up to the call: the direct arm copies the 20-byte user to [rsp]
# and passes the payload (+8); the wrapper arm passes the payload last.
DIRECT_ARM = ['add r12, 8', 'mov eax, dword ptr [r13 + 0x10]', 'mov dword ptr [rsp + 0x10], eax',
              'movups xmm0, xmmword ptr [r13]', 'movaps xmmword ptr [rsp], xmm0',
              'lea rdi, [rsp + 0x70]', 'mov rdx, rsp', 'mov rsi, r12', 'mov rcx, r15', 'call CALLEE']
WRAPPER_ARM = ['add r15, 8', 'mov rdi, rsp', 'mov rsi, r13', 'mov rdx, r12', 'mov rcx, r15',
               'call CALLEE']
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


def decode(image, start):
    """Linear decode of one whole FDE."""
    size = image.fdes[start]['end'] - start
    insns = list(MD.disasm(image.body(start, size), start))
    require(sum(i.size for i in insns) == size, f'decode {start:#x}')
    return insns


def reaches(insn, va):
    for op in insn.operands:
        if (op.type == capstone.x86.X86_OP_IMM and op.imm == va and insn.imm_size == 4
                and (insn.group(capstone.CS_GRP_JUMP) or insn.group(capstone.CS_GRP_CALL))):
            return True
        if (op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP
                and insn.address + insn.size + op.mem.disp == va):
            return True
    return False


def references(image, va):
    """Every instruction in .text whose rel32 or RIP-relative disp32 reaches va
    (field followed by 0, 1, 2 or 4 immediate bytes), confirmed by decoding its
    FDE from the start, and every .rela.dyn RELATIVE slot that holds va."""
    text = image.secs['.text']
    raw = np.frombuffer(image.data, np.uint8, text['size'], text['offset']).astype(np.int64)
    n = len(raw) - 3
    word = raw[:n] | raw[1:n + 1] << 8 | raw[2:n + 2] << 16 | raw[3:n + 3] << 24
    word -= (word >= 1 << 31).astype(np.int64) << 32
    field = np.arange(n, dtype=np.int64) + text['address']
    starts = sorted(image.fdes)
    sites = set()
    for tail in (0, 1, 2, 4):
        for k in np.nonzero(field + 4 + tail + word == va)[0]:
            at = int(field[k])
            f = starts[bisect.bisect_right(starts, at) - 1]
            if at >= image.fdes[f]['end']:
                continue
            sites |= {i.address for i in decode(image, f)
                      if i.address <= at < i.address + i.size and reaches(i, va)}
    rela = image.secs['.rela.dyn']
    rows = np.frombuffer(image.data, [('slot', '<u8'), ('info', '<u8'), ('addend', '<i8')],
                         rela['size'] // 24, rela['offset'])
    slots = rows['slot'][((rows['info'] & 0xffffffff) == 8) & (rows['addend'] == va)]
    return sorted(sites), [int(x) for x in slots]


def arm(image, dispatcher, table, entry, callee, pattern):
    """The dispatcher's table index for TAG leads to `entry`, whose straight-line
    code matches `pattern` and ends in a call of `callee`; returns the call site."""
    insns = decode(image, dispatcher)
    k = next(k for k, i in enumerate(insns) if i.mnemonic == 'jmp' and i.op_str == 'rcx')
    head = [f'{i.mnemonic} {i.op_str}' for i in insns[k - 6:k + 1]]
    lea = insns[k - 3]
    require(lea.address + lea.size + lea.operands[1].mem.disp == table, 'dispatch table')
    require(head == [h.replace('[rip + TABLE]', f'[rip {"+" if lea.operands[1].mem.disp >= 0 else "-"} '
                               f'{abs(lea.operands[1].mem.disp):#x}]') for h in HEAD], 'dispatch head')
    index = TAG - 0x86
    at = image._offset('.rodata', table) + 4 * index
    require(table + struct.unpack_from('<i', image.data, at)[0] == entry, 'table entry')
    k = next(k for k, i in enumerate(insns) if i.address == entry)
    code = [f'{i.mnemonic} {i.op_str}' for i in insns[k:k + len(pattern)]]
    require(code == [p.replace('CALLEE', hex(callee)) for p in pattern], 'arm code')
    return insns[k + len(pattern) - 1].address


def guards(image, wrapper, site, want):
    """The two calls before the handler call, each followed by a 0x1a2 test of the result word."""
    insns = decode(image, wrapper)
    k = next(k for k, i in enumerate(insns) if i.address == site)
    calls = [j for j in range(k) if insns[j].mnemonic == 'call'
             and insns[j].operands[0].type == capstone.x86.X86_OP_IMM][-2:]
    for j in calls:
        cmp, jne = insns[j + 1], insns[j + 2]
        require(re.fullmatch(r'cmp word ptr \[rsp \+ 0x[0-9a-f]+\], 0x1a2', f'{cmp.mnemonic} {cmp.op_str}')
                and jne.mnemonic == 'jne', 'guard test')
    require(tuple(insns[j].operands[0].imm for j in calls) == want, 'guard callees')


def observe(image, elf, role, start, clone, apply, direct_route, wrapper_route):
    require(image.fdes[start]['end'] == start + SIZE, 'FDE')
    body = image.body(start, SIZE)
    insns = list(MD.disasm(body, start))
    require(sum(i.size for i in insns) == SIZE and len(insns) == 239, 'decode')
    d0, dtable, dentry, dsite = direct_route
    w0, wtable, wentry, wrapper, wsite, pair = wrapper_route
    sites, slots = references(image, start)
    require(sites == sorted([dsite, wsite]) and not slots, f'caller set {[hex(x) for x in sites]}')
    require(arm(image, d0, dtable, dentry, start, DIRECT_ARM) == dsite, 'direct call site')
    require(references(image, wrapper) == ([arm(image, w0, wtable, wentry, wrapper, WRAPPER_ARM)], []),
            'wrapper caller')
    require(any(i.address == wsite and i.mnemonic == 'call' and i.op_str == hex(start)
                for i in decode(image, wrapper)), 'wrapper call site')
    guards(image, wrapper, wsite, pair)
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
    print(f'{role} {start:#x}+{SIZE} callees {clone:#x} {apply:#x} '
          f'tables {leas[0]:#x} {leas[1]:#x} got {len(got)} sha256 {digest(body)[:16]}')
    print(f'  callers in .text {" ".join(hex(x) for x in sites)}; RELATIVE slots {len(slots)}')
    print(f'  direct: {d0:#x} table {dtable:#x}[{TAG - 0x86}] (tag {TAG:#x}) arm {dentry:#x} call {dsite:#x}')
    print(f'  wrapper: {w0:#x} table {wtable:#x}[{TAG - 0x86}] arm {wentry:#x} calls {wrapper:#x}; '
          f'guards {pair[0]:#x} {pair[1]:#x} == 0x1a2; call {wsite:#x}')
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
