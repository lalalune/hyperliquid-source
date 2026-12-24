"""RE-015 #3909. Static ELF analysis. Only the independent probe runs."""
import hashlib
import io
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CALLER = 0x14ce860
REF = 0x14c2880
WARN = 0x15a12e0
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True


def check(value, why):
    if not value:
        raise ValueError(why)


class Image:
    def __init__(self, data):
        self.elf = ELFFile(io.BytesIO(data))
        self.data = data
        self.sections = [s for s in self.elf.iter_sections() if s['sh_flags'] & 2
                         and s['sh_type'] != 'SHT_NOBITS']
        self.rel = {a: v for a, k, v in struct.iter_unpack(
            '<QQq', self.elf.get_section_by_name('.rela.dyn').data()) if k == 8}

    def read(self, va, n):
        for s in self.sections:
            delta = va - s['sh_addr']
            if 0 <= delta <= s['sh_size'] - n:
                i = s['sh_offset'] + delta
                return self.data[i:i+n]
        raise ValueError(hex(va))


def decode(data, va):
    ins = list(MD.disasm(data, va))
    check(sum(i.size for i in ins) == len(data), 'decode extent')
    return ins


def refs(data, va):
    return {i.address - va + i.disp_offset: i.address + i.size + i.disp
            for i in decode(data, va) for op in i.operands
            if op.type == capstone.CS_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP}


def fdes(node):
    # Both CIEs used here have R = DW_EH_PE_pcrel | DW_EH_PE_sdata4.
    wanted = {WARN: 3393, CALLER: 120, REF: 47, 0x14cd3b0: 73,
              0x14c3e40: 251, 0x14c3f60: 19, 0x1680500: 448, 0x5c9b830: 205}
    with (ROOT / 'work/index/node-115-fde.tsv').open() as rows:
        next(rows)
        for line in rows:
            a, end, _, _, ptr, cie, *_ = line.split()
            a = int(a, 16)
            if a not in wanted:
                continue
            ptr, cie = int(ptr, 16), int(cie, 16)
            size, back, off, n = struct.unpack('<IIiI', node.read(ptr, 16))
            check(size >= 12 and ptr+4-back == cie and ptr+8+off == a
                  and a+n == int(end, 16) and n == wanted.pop(a), 'FDE')
            hdr = node.read(cie+4, 22)
            check(hdr[:13] == bytes.fromhex('00000000017a5200017810011b') or
                  (hdr.startswith(b'\0\0\0\0\1zPLR\0\1\x78\x10\7') and hdr[20] == 27), 'CIE')
            print(f'FDE {ptr:#x} {a:#x}+{n}')
    check(not wanted, 'missing FDE')


def warning(node, body):
    ins = decode(body, WARN)
    by_pc = {i.address: i for i in ins}
    for i in ins:
        if i.group(capstone.CS_GRP_JUMP) and i.operands[0].type == capstone.CS_OP_IMM:
            check(i.operands[0].imm in by_pc, 'branch boundary')
    path = [i for i in ins if i.address <= 0x15a14f3]
    check([(i.address, i.op_str) for i in path if i.group(capstone.CS_GRP_JUMP)] ==
          [(0x15a132d, '0x15a1d5d'), (0x15a13f9, '0x15a1d17')], 'fallthrough')
    for pc, op in {
        0x15a1303: 'mov byte ptr [rsp + 0xf], dl',
        0x15a142b: 'lea rax, [rsp + 0xf]',
        0x15a1430: 'mov qword ptr [rsp + 0x120], rax',
        0x15a14a3: 'lea r12, [rsp + 0x120]',
        0x15a14ab: 'mov qword ptr [rsp + 0x40], r12',
        0x15a14b7: 'mov qword ptr [rsp + 0x48], rax',
        0x15a14ee: 'lea rsi, [rsp + 0x10]',
    }.items():
        i = by_pc[pc]
        check(i.mnemonic + ' ' + i.op_str == op, 'argument flow')
    for pc, prefix, dest in [(0x15a14b0, 'lea rax,', CALLER),
                             (0x15a14e7, 'lea rdi,', 0x43378f),
                             (0x15a14f3, 'call qword', 0x64e0ae8)]:
        i = by_pc[pc]
        check((i.mnemonic + ' ' + i.op_str).startswith(prefix)
              and list(refs(bytes(i.bytes), pc).values()) == [dest], 'warning xref')
    parts = [b' WARN >>> ', b' @@ ', b' @@ [chain: ', b'] @ [binary_index: ',
             b'] @ [prev_downloaded_index: ', b']\n\n']
    fmt = b''.join(bytes([192, len(p)]) + p for p in parts) + b'\0'
    check(node.read(0x43378f, len(fmt)) == fmt and node.rel[0x64e0ae8] == 0x5c9b830,
          'warning format')
    print('WARN fallthrough dl -> rsp+0xf -> +0x120 -> argument[3] (+0x40,+0x48)',
          hex(CALLER), 'print', hex(node.rel[0x64e0ae8]), fmt)


def compare(probe, node, src, dst, n, fields):
    a, b = probe.read(src, n), node.read(dst, n)
    relocs = [r for r in probe.elf.get_section_by_name('.rela.text').iter_relocations()
              if src <= r['r_offset'] < src+n]
    kinds = {r['r_offset']-src: r['r_info_type'] for r in relocs}
    check(kinds == fields and len(kinds) == len(relocs), 'ELF fields')
    diff = [i for i in range(n) if a[i] != b[i]]
    check(set(diff) <= {p+j for p in fields for j in range(4)}, 'non-field difference')
    print(f'{src:#x} -> {dst:#x} raw {n-len(diff)}/{n} diff={diff} probe={a.hex()}')
    if not fields:
        return
    x, y = refs(a, src), refs(b, dst)
    check(x.keys() == y.keys() == fields.keys(), 'RIP fields')
    for r in relocs:
        off = r['r_offset'] - src
        sym = probe.elf.get_section_by_name('.symtab').get_symbol(r['r_info_sym'])
        dest = x[off] if fields[off] == 2 else probe.rel[x[off]]
        check(dest == sym['st_value'] + r['r_addend'] + 4, 'symbol resolution')
        print(f" +{off} R_X86_64_{'PC32' if fields[off]==2 else 'GOTPCREL'}",
              sym.name or probe.elf.get_section(sym['st_shndx']).name,
              r['r_addend'], hex(x[off]), '->', hex(y[off]))
    return x, y


def names(img, links):
    lengths = struct.unpack('<4Q', img.read(links[12], 32))
    pointers = [img.rel[links[23]+8*i] for i in range(4)]
    result = [img.read(p, n) for p, n in zip(pointers, lengths)]
    check(result == [b'Local', b'Sandbox', b'Testnet', b'Mainnet'], 'chain table order')
    print('RELATIVE names', list(map(hex, pointers)), result)


def binding(probe, node):
    roots = [s['st_value'] for s in probe.elf.get_section_by_name('.symtab').iter_symbols()
             if 'LimitedDisplay' in s.name and s['st_size'] == 120]
    root, = roots
    x, y = compare(probe, node, root, CALLER, 120, {26:2, 38:2, 45:2, 61:9, 103:2})
    check(y[26] == REF, 'forwarder')
    for img, va in [(probe, root), (node, CALLER)]:
        jumps = [(i.mnemonic, i.operands[0].imm-va) for i in decode(img.read(va, 120), va)
                 if i.group(capstone.CS_GRP_JUMP)]
        check(jumps == [('jne', 115), ('je', 88)], 'adapter CFG')
    for off, literal in [(45, b'\xc0\0'), (103, b'[...]')]:
        check(probe.read(x[off], len(literal)) == node.read(y[off], len(literal)) == literal,
              'format data')
    a, b = compare(probe, node, x[26], REF, 47, {12:2, 23:2})
    names(probe, a)
    names(node, b)
    tables = []
    for img, links in [(probe, x), (node, y)]:
        vt = links[38]
        check(img.read(vt, 24) == struct.pack('<QQQ', 0, 16, 8)
              and not any(vt+i in img.rel for i in (0, 8, 16)), 'writer layout')
        row = [img.rel[vt+i] for i in (24, 32, 40)] + [img.rel[links[61]]]
        tables.append(row)
        print('writer RELATIVE slots + GOT', list(map(hex, row)))
    check(tables[1] == [0x14cd3b0, 0x14c3e40, 0x14c3f60, 0x1680500], 'writer targets')
    for src, dst, n in zip(*tables, (73, 251, 19, 448)):
        if n == 19:
            u, v = compare(probe, node, src, dst, n, {9:2, 15:9})
            for links, writer in [(x, u), (y, v)]:
                check(writer == {9:links[38], 15:links[61]}, 'writer back edges')
        else:
            compare(probe, node, src, dst, n, {})
    return b


def negative(reason, fn):
    try:
        fn()
    except ValueError as err:
        check(str(err) == reason, 'wrong rejection')
        print('rejected:', reason)
    else:
        raise ValueError('accepted corruption')


def main():
    raw = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    check(hashlib.sha256(raw).hexdigest() == SHA, 'digest')
    print(SHA, 'capstone', capstone.__version__, 'pyelftools', elftools.__version__)
    node = Image(raw)
    fdes(node)
    body = node.read(WARN, 3393)
    warning(node, body)
    bad = bytearray(body)
    bad[0x15a1306-WARN] ^= 1
    negative('argument flow', lambda: warning(node, bytes(bad)))
    rust = ['rustc', '+1.95.0']
    print(subprocess.check_output(rust + ['-V'], text=True).strip())
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        lib = Path(tmp)/'libgconst_gc.rlib'
        exe = Path(tmp)/'probe'
        flags = rust + ['--edition=2021', '-O']
        subprocess.run(flags + ['--crate-name', 'gconst_gc', '--crate-type', 'rlib',
                        'src/global-constants/identity/chain_debug/gc/src/lib.rs',
                        '-o', lib], cwd=ROOT, check=True)
        subprocess.run(flags + ['-C', 'overflow-checks=yes', '-C', 'lto=thin',
                        '-C', 'link-arg=-Wl,--emit-relocs', '--extern', f'gconst_gc={lib}',
                        (HERE/'probe.rs').relative_to(ROOT), '-o', exe], cwd=ROOT, check=True)
        check(subprocess.check_output([exe]) == b'Local\nSandbox\nTestnet\nMainnet\n', 'probe')
        links = binding(Image(exe.read_bytes()), node)
    slot = links[23]
    node.rel[slot], node.rel[slot+8] = node.rel[slot+8], node.rel[slot]
    negative('chain table order', lambda: names(node, links))
    print('PASS')


if __name__ == '__main__':
    main()
