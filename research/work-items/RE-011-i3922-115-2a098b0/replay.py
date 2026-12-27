"""Offline comparison. Run from repository root. No target or object execution."""
from hashlib import file_digest, sha256
from pathlib import Path
from struct import unpack, pack
import subprocess
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START = 0x2a098b0
cs = Cs(CS_ARCH_X86, CS_MODE_64)
cs.detail = True


def check(ok, what):
    if not ok:
        raise ValueError(what)


def decode(data, va):
    ins = list(cs.disasm(data, va))
    check(sum(i.size for i in ins) == len(data), 'decode')
    for i in ins:
        print(f'{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip())
    return {i.address: i for i in ins}


def target(f):
    check(file_digest(f, 'sha256').hexdigest() == SHA, 'digest')
    print(HERE.name, SHA, 'python3', f'research/work-items/{HERE.name}/replay.py')
    elf = ELFFile(f)

    def read(va, n):
        off, = elf.address_offsets(va, n)
        f.seek(off)
        data = f.read(n)
        check(len(data) == n, 'short read')
        return data

    h = elf.get_section_by_name('.eh_frame_hdr')['sh_addr']
    check(read(h, 4) == bytes([1, 27, 3, 59]), 'header')
    lo, hi = 0, unpack('<I', read(h+8, 4))[0]
    while lo < hi:
        mid = (lo+hi)//2
        pc, entry = unpack('<ii', read(h+12+8*mid, 8))
        if h+pc == START:
            break
        if h+pc < START:
            lo = mid+1
        else:
            hi = mid
    else:
        raise ValueError('missing FDE')
    fd = h+entry
    size, back, delta, length = unpack('<IIiI', read(fd, 16))
    check((fd, size, fd+8+delta, length) == (0x1169474, 80, START, 5129), 'extent')
    print('FDE', hex(fd), read(fd, 16).hex(), 'CIE', hex(fd+4-back),
          read(fd+4-back, 28).hex(), 'worker sha256', sha256(read(START, length)).hexdigest())
    ins = {}
    for a, b in [(0x2a098c7, 0x2a098cc), (0x2a0a341, 0x2a0a36e),
                 (0x2a0a64b, 0x2a0a72f), (0x2a0a869, 0x2a0a905),
                 (0x2b7bd40, 0x2b7bdac)]:
        ins.update(decode(read(a, b-a), a))

    def rip(a):
        i = ins[a]
        return a+i.size+i.operands[-1].mem.disp

    table, ptr = rip(0x2a0a6b7), rip(0x2a0a6c2)
    check((table, ptr) == (0x602e58, 0x6445a70), 'table bases')
    rela = elf.get_section_by_name('.rela.dyn')
    slots = [ptr+8*j for j in range(3)]
    got = rip(0x2b7bd6c)
    rows = [r for r in rela.iter_relocations() if r['r_offset'] in slots+[got]]
    check(len(rows) == 4 and sorted(r['r_offset'] for r in rows) == slots+[got], 'slots')
    by_slot = {r['r_offset']: r for r in rows}
    copy = by_slot[got]
    sym = elf.get_section_by_name('.dynsym').get_symbol(copy['r_info_sym'])
    check(copy['r_info_type'] == 6 and sym.name == 'memcpy', 'copy')
    print(hex(got), sym.name)
    sizes = read(table, 24)
    addresses = []
    messages = []
    print('lengths', sizes.hex(), 'unrelocated pointers', read(ptr, 24).hex())
    for slot, n in zip(slots, unpack('<3Q', sizes)):
        r = by_slot[slot]
        check(r['r_info'] == 8, 'RELATIVE')
        va = r['r_addend']
        addresses.append(va)
        messages.append(read(va, n))
        print(hex(slot), 'RELATIVE', hex(va), n, messages[-1])
    fields = []
    for store, literal, reg in [(0x2a0a902, 0x2a0a8f8, 'rax'),
                                (0x2a0a8ec, 0x2a0a6fa, 'bpl'),
                                (0x2a0a8b3, None, 'rbx'), (0x2a0a8f0, None, 'r15'),
                                (0x2a0a8b7, None, 'r12')]:
        i = ins[store]
        dst, src = i.operands
        check(i.reg_name(dst.mem.base) == 'rdx' and i.reg_name(src.reg) == reg, 'store')
        fields.append(dst.mem.disp)
        if literal:
            fields.append(ins[literal].operands[1].imm % (1 << 64))
    print('offsets and constants', list(map(hex, fields)))
    return sizes, addresses, messages, fields


def compare(ref, obj):
    sizes, addresses, messages, fields = ref
    elf = ELFFile(obj)
    base = '.rodata..Lswitch.table.message'
    lens = elf.get_section_by_name(base).data()
    check(lens == sizes, 'lengths')
    check(elf.get_section_by_name('.rodata.FIELDS').data() == pack('<7Q', *fields), 'layout')
    decode(elf.get_section_by_name('.text.message').data(), 0)
    code_rel = elf.get_section_by_name('.rela.text.message')
    symtab = elf.get_section(code_rel['sh_link'])
    names = []
    for r in code_rel.iter_relocations():
        sym = symtab.get_symbol(r['r_info_sym'])
        names.append(elf.get_section(sym['st_shndx']).name)
        print('code relocation', r['r_offset'], r['r_info_type'], r['r_addend'], names[-1])
    rel = next(s for s in elf.iter_sections() if s.name.startswith('.rela'+base))
    raw = elf.get_section(rel['sh_info']).data()
    check(names == [base, elf.get_section(rel['sh_info']).name], 'code references')
    print(rel.name, raw.hex(), 'lengths', lens.hex())
    symbols = elf.get_section(rel['sh_link'])
    rows = list(rel.iter_relocations())
    check(len(rows) == 3, 'count')
    placed = []
    for j, r in enumerate(rows):
        symbol = symbols.get_symbol(r['r_info_sym'])
        section = elf.get_section(symbol['st_shndx'])
        data = section.data()
        print(j, r['r_offset'], r['r_info_type'], r['r_addend'], section.name, data)
        # PC32 entries include the entry offset in A to express S - table_base.
        check(symbol['st_value'] == 0 and data == messages[j], 'payload')
        placed.append(0x941d03 + sum(len(m) for m in messages[:j]))
    if len(raw) != 24:
        check(len(raw) == 12 and all((r['r_offset'], r['r_info_type'], r['r_addend']) ==
              (4*j, 2, 4*j) for j, r in enumerate(rows)), 'unexpected baseline')
        return False
    check(raw == bytes(24) and all((r['r_offset'], r['r_info_type'], r['r_addend']) ==
          (8*j, 1, 0) for j, r in enumerate(rows)), 'absolute entries')
    check(placed == addresses, 'placement')
    print('placed pointers', pack('<3Q', *placed).hex())
    return True


def main():
    with open('artifacts/node/115/hl-node', 'rb') as f:
        ref = target(f)
    compiler = ['rustup', 'run', '1.95.0', 'rustc']
    print(subprocess.check_output(compiler+['--version'], text=True).strip())
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp)/'candidate.o'
        for static in (False, True):
            cmd = compiler + ['--target', 'x86_64-unknown-linux-gnu', '--crate-type', 'lib',
                              '-O', '--emit=obj', 'override.rs']
            if static:
                cmd += ['-C', 'relocation-model=static']
            print(' '.join(cmd), '-o <temp>/candidate.o')
            subprocess.run(cmd+['-o', path], cwd=HERE, check=True)
            print('object sha256', sha256(path.read_bytes()).hexdigest())
            with path.open('rb') as obj:
                check(compare(ref, obj) == static, 'comparison')
            print('PASS 3 x 64-bit' if static else 'MISMATCH 3 x 32-bit relative')
        sizes, addresses, messages, fields = ref
        for reason, bad in [('lengths', (sizes[:-1]+b'1', addresses, messages, fields)),
                            ('payload', (sizes, addresses, messages[::-1], fields)),
                            ('placement', (sizes, addresses[::-1], messages, fields)),
                            ('layout', (sizes, addresses, messages, fields[:-1]+[32]))]:
            try:
                with path.open('rb') as obj:
                    compare(bad, obj)
            except ValueError as e:
                check(str(e) == reason, 'wrong rejection')
                print('REJECT', reason)
            else:
                raise ValueError('accepted '+reason)


if __name__ == '__main__':
    main()
