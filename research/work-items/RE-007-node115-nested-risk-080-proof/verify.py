"""Static offline verification of the rank fold's two cleanup states."""
from hashlib import sha256
from pathlib import Path
import os
import struct
import subprocess

import capstone
import elftools
from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[3]
NODE = ROOT / 'artifacts/node/115/hl-node'
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START = 0x3913ec0
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True


def require(ok, message):
    if not ok:
        raise ValueError(message)


def one(items):
    item, = items
    return item


def read(elf, section, addr, size):
    s = elf.get_section_by_name(section)
    off = addr - s['sh_addr']
    require(0 <= off <= s['sh_size'] - size, section)
    elf.stream.seek(s['sh_offset'] + off)
    return elf.stream.read(size)


def tables(data):
    # LLVM LPStart omitted, no type table, ULEB128 call site encoding.
    require(data[:3] == bytes([255, 255, 1]), 'LSDA header')
    i = 3

    def uleb():
        nonlocal i
        value = 0
        for shift in range(0, 64, 7):
            b = data[i]
            i += 1
            value |= (b & 127) << shift
            if b < 128:
                return value
        raise ValueError('ULEB overflow')

    length = uleb()
    end = i + length
    rows = []
    while i < end:
        start, size, pad, action = (uleb() for _ in range(4))
        require(action == 0 and size > 0, 'cleanup action')
        rows.append((start, start + size, pad))
    require(i == end and not any(data[end:]), 'LSDA extent')
    return rows


def routes(data, calls):
    rows = tables(data)
    pads = [one(p for a, b, p in rows if a <= pc - START < b)
            for pc in calls]
    require(pads == [0x15d, 0x15d, 0x149, 0, 0], 'wrong cleanup route')
    return rows


def compare(name, src, dst, fields):
    require(len(src) == len(dst), name + ' length')
    diff = [i for i, (a, b) in enumerate(zip(src, dst)) if a != b]
    require(all(any(f <= i < f + 4 for f in fields) for i in diff), name)
    print(name, 'raw_equal', len(src) - len(diff), '/', len(src),
          'diff_offsets', ','.join(map(hex, diff)) or '-')
    print('object', src.hex())
    for f in fields:
        print('field', hex(f), src[f:f+4].hex(), 'vs', dst[f:f+4].hex())


def relocations(elf, section):
    rel = elf.get_section_by_name('.rela' + section)
    syms = elf.get_section(rel['sh_link'])
    for r in rel.iter_relocations():
        s = syms.get_symbol(r['r_info_sym'])
        name = s.name or elf.get_section(s['st_shndx']).name
        yield r['r_offset'], r['r_info_type'], r['r_addend'], name


def definitions(directory, pattern, predicate):
    for obj in sorted((directory / 'release/deps').glob(pattern)):
        with obj.open('rb') as f:
            elf = ELFFile(f)
            for sym in elf.get_section_by_name('.symtab').iter_symbols():
                if sym['st_size'] and predicate(sym):
                    yield obj, elf.get_section(sym['st_shndx']).name


def frame(node, obj, section):
    # Follow object PC32 references, independently follow target FDE pointers.
    eh = obj.get_section_by_name('.eh_frame').data()
    rel = list(relocations(obj, '.eh_frame'))
    off = one(o for o, t, a, n in rel if (t, a, n) == (2, 0, section)) - 8
    ls = one(n for o, t, a, n in rel if (o, t, a) == (off + 17, 2, 0))
    require(ls == '.gcc_except_table.' + section[6:], 'LSDA symbol')
    cie = off + 4 - struct.unpack_from('<I', eh, off+4)[0]
    require((cie+19, 2, 0, 'DW.ref.rust_eh_personality') in rel, 'personality')
    print('eh_frame PC32 addend=0', hex(cie+19), 'DW.ref.rust_eh_personality',
          hex(off+8), section, hex(off+17), ls)
    fva = 0x1225444
    fde = read(node, '.eh_frame', fva, 84)
    length, back, pc, size, aug, ptr = struct.unpack_from('<IIiIBi', fde)
    require((length, fva+8+pc, size, aug) == (80, START, 383, 4), 'target FDE')
    cva = fva + 4 - back
    lva = fva + 17 + ptr
    print('CIE FDE LSDA', hex(cva), hex(fva), hex(lva))
    compare('CIE', eh[cie:cie+32], read(node, '.eh_frame', cva, 32), [19])
    compare('FDE', eh[off:off+84], fde, [4, 8, 17])
    src = obj.get_section_by_name(ls).data()
    dst = read(node, '.gcc_except_table', lva, len(src))
    compare('LSDA with alignment', src, dst, [])
    personality = cva + 19 + struct.unpack(
        '<i', read(node, '.eh_frame', cva+19, 4))[0]
    require(list(relocations(obj, '.data.DW.ref.rust_eh_personality')) ==
            [(0, 1, 0, 'rust_eh_personality')], 'object personality reference')
    return dst, personality


def cleanup(code, calls):
    ins = {i.address: i for i in MD.disasm(code, START)}
    require(sum(i.size for i in ins.values()) == len(code), 'decode')
    require([a for a, i in ins.items() if i.mnemonic == 'call'] == calls, 'calls')
    for i in ins.values():
        if i.group(capstone.CS_GRP_JUMP):
            require(i.operands[0].imm in ins, 'branch boundary')
    for pad in (0x149, 0x15d):
        for empty in (True, False):
            pc = START + pad
            path = []
            while len(path) < 20:
                i = ins[pc]
                path.append(pc)
                if pc == calls[-1]:
                    break
                if i.mnemonic == 'jmp' or (empty and i.mnemonic == 'je'):
                    pc = i.operands[0].imm
                else:
                    pc += i.size
            require(path[-1] == calls[-1] and (calls[-2] in path) != empty,
                    'cleanup exit')
            print('capacity', 'zero' if empty else 'nonzero', 'path',
                  ' '.join(hex(a - START) for a in path))
    for a, i in ins.items():
        if a >= START + 0x149 or 0x3913f84 <= a <= 0x3913fb0 or a in (
                0x3913f27, 0x3913f2a, 0x3913f3b, 0x3913f43):
            print(hex(a), i.mnemonic, i.op_str)
    return ins


def verify(node, obj, section, directory):
    lsda, personality = frame(node, obj, section)
    code = read(node, '.text', START, 383)
    rel = list(relocations(obj, section))
    compare('fold', obj.get_section_by_name(section).data(), code, [r[0] for r in rel])
    calls = [0x3913f48, 0x3913f74, 0x3913fa2, 0x3914031, 0x391403a]
    ins = cleanup(code, calls)
    print('LSDA ranges [start,end), pad', routes(lsda, calls))
    # Swap the two valid ULEB landing-pad fields without changing record length.
    bad = bytearray(lsda)
    bad[7:9], bad[13:15] = bad[13:15], bad[7:9]
    try:
        routes(bad, calls)
    except ValueError as e:
        require(str(e) == 'wrong cleanup route', 'unexpected control')
        print('rejected swapped pads', bad.hex(), str(e))
    else:
        raise ValueError('accepted swapped pads')

    got = {p: v for p, t, v in struct.iter_unpack(
        '<QQq', node.get_section_by_name('.rela.dyn').data()) if t == 8}
    require(got[personality] == 0x5cad7b0, 'personality binding')
    print('R_X86_64_64 +0 rust_eh_personality vs RELATIVE',
          hex(personality), '->', hex(got[personality]))
    for pc, (offset, kind, add, symbol), dest in zip(
            calls, rel, [0x4716be0, 0x446b840, 0x43bbe20, 0x635de30, 0x63f0a50],
            strict=True):
        i = ins[pc]
        end = pc + i.size
        require(offset == end - START - 4 and add == -4, 'call field')
        if i.operands[0].type == capstone.CS_OP_MEM:
            slot = end + i.disp
            require(kind == 9 and got[slot] == dest, 'GOT binding')
            print('RELATIVE', hex(slot), '->', hex(dest))
        else:
            require(kind == 4 and i.operands[0].imm == dest, 'direct binding')
        print(hex(pc), hex(offset), kind, add, symbol, '->', hex(dest))
    grow = rel[2][3]
    require('grow_one' in grow and grow.endswith('4rows'), 'rows symbol')
    path, name = one(definitions(directory, 'recon-*.rows-*.o', lambda s: s.name == grow))
    with path.open('rb') as f:
        child = ELFFile(f)
        body = child.get_section_by_name(name).data()
        print('rows growth definition', len(body), body.hex(), list(relocations(child, name)))
    helper = read(node, '.text', 0x43bbe20, 100)
    for i in MD.disasm(helper, 0x43bbe20):
        if i.address in (0x43bbe46, 0x43bbe4c, 0x43bbe55):
            print(hex(i.address), i.mnemonic, i.op_str)
    plt = one(MD.disasm(read(node, '.plt', 0x63f0a50, 6), 0x63f0a50))
    slot = plt.address + plt.size + plt.disp
    jump = node.get_section_by_name('.rela.plt')
    sym = one(r['r_info_sym'] for r in jump.iter_relocations() if r['r_offset'] == slot)
    require(node.get_section(jump['sh_link']).get_symbol(sym).name == '_Unwind_Resume',
            'resume import')
    print('resume import slot', hex(slot))


def main():
    version = subprocess.check_output(['rustc', '+1.95.0', '--version'], text=True).strip()
    require(version.startswith('rustc 1.95.0 '), 'rustc')
    print(version, 'capstone', capstone.__version__, 'elftools', elftools.__version__)
    require(sha256(NODE.read_bytes()).hexdigest() == DIGEST, 'digest')
    print('node #115', DIGEST)
    directory = ROOT / 'work/n080/build'
    env = dict(os.environ, CARGO_TARGET_DIR=str(directory),
               RUSTFLAGS='-C save-temps -C symbol-mangling-version=v0')
    subprocess.run(['cargo', '+1.95.0', 'build', '-j2', '--offline', '--locked',
                    '--release', '--bin', 'recon', '--manifest-path',
                    str(ROOT / 'src/node115-risk-rank-collect/Cargo.toml')],
                   env=env, check=True)
    path, section = one(definitions(directory, 'recon-*.recon.*.rcgu.o',
                                    lambda s: s['st_size'] == 383 and 'consume_iter' in s.name))
    with NODE.open('rb') as n, path.open('rb') as o:
        verify(ELFFile(n), ELFFile(o), section, directory)


if __name__ == '__main__':
    main()
