"""RE-006 #3915. Static #115 admission adapter comparison from repository root."""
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
TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START = 0x5a22890
PEERS = (0x2894640, 0x517a600)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def source(path, digest):
    data = (HERE.parent / ('RE-006-node115-' + path)).read_bytes()
    check(hashlib.sha256(data).hexdigest() == digest, path)
    return data.decode()


def symbol(elf, section, rel):
    sym = elf.get_section(section['sh_link']).get_symbol(rel['r_info_sym'])
    return sym.name or elf.get_section(sym['st_shndx']).name


def compile_wrap(tmp):
    # Use only the two licensed declarations and the allocator module.
    model = source('admission-error-wrap/harness/src/main.rs',
                   'd86833b02c16d13ed48accb184bd1565bacf3ce309b5d5c7b8e59525b7b81a5b')
    types = model[model.index('pub mod inner'):model.index('#[inline(never)]\nfn wrap')]
    (tmp / 'types.rs').write_text(types.replace('use meta::*;\n', ''))
    sweep = source('orderbook-p03-user-sweep-58f9f90/lib.rs',
                   '21468f82be7e0c4f12940310edab6d2bee94d9ff285dc5795babf38ca7114cf3')
    (tmp / 'allocator.rs').write_text(sweep[:sweep.index('\n}\n')+3])
    (tmp / 'wrap.rs').write_bytes((HERE / 'wrap.rs').read_bytes())
    rust = ['rustc', '+1.95.0']
    print(subprocess.check_output(rust + ['-V'], text=True).strip(),
          'capstone', capstone.__version__, 'pyelftools', elftools.__version__)
    cmd = rust + ['--edition=2021', '-O', '-Coverflow-checks=on', '-Clto=thin',
                  '-Ccodegen-units=8', '--emit=obj', 'wrap.rs']
    print(*cmd)
    subprocess.run(cmd, cwd=tmp, check=True)
    matches = []
    for path in tmp.glob('wrap.wrap.*.o'):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        if obj.get_section_by_name('.text.wrap'):
            matches.append(obj)
    obj, = matches
    sec = obj.get_section_by_name
    code = sec('.text.wrap').data()
    rel = sec('.rela.text.wrap')
    fields = [(r['r_offset'], r['r_info_type'], symbol(obj, rel, r), r['r_addend'])
              for r in rel.iter_relocations()]
    unwind = sec('.rela.eh_frame')
    offsets = {symbol(obj, unwind, r): r['r_offset'] for r in unwind.iter_relocations()
               if r['r_info_type'] == 2 and r['r_addend'] == 0}
    pc = offsets['.text.wrap']
    check(offsets['.gcc_except_table.wrap'] == pc+9, 'object LSDA pointer')
    frame = sec('.eh_frame').data()
    length, = struct.unpack_from('<I', frame, pc-8)
    return code, fields, frame[pc-8:pc-4+length], sec('.gcc_except_table.wrap').data()


def data(section, address, size):
    s = elf.get_section_by_name(section)
    off = address - s['sh_addr']
    check(0 <= off <= s['sh_size'] - size, section)
    pos = s['sh_offset'] + off
    return image[pos:pos+size]


def frame(a, size):
    p = index[a]
    length, back, delta, extent, aug = struct.unpack('<IIiIB', data('.eh_frame', p, 17))
    cie = data('.eh_frame', p+4-back, 26)
    check(cie[9:14] == b'zPLR\0' and cie[23:25] == b'\x1b\x1b', 'CIE encoding')
    check(p+8+delta == a and extent == size and aug == 4, 'FDE range')
    raw = data('.eh_frame', p, length+4)
    return raw, p+17+struct.unpack_from('<i', raw, 17)[0]


def decoded(a, size):
    frame(a, size)
    ins = {i.address-a: i for i in md.disasm(data('.text', a, size), a)}
    check(sum(i.size for i in ins.values()) == size, 'partial decode')
    return ins


def call(ins, off):
    i = ins[off]
    check(i.mnemonic == 'call' and i.operands[0].type == capstone.CS_OP_IMM, 'direct call')
    return i.operands[0].imm


def rip(i):
    op = i.operands[0]
    check(op.type == capstone.CS_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP, 'RIP')
    return i.address+i.size+op.mem.disp


def consumers():
    for a, settle in [(0x55556a0, 0x593cad0), (0x55581e0, 0x593be40)]:
        ins = decoded(a, 11072)
        check(call(ins, 0x1ae4) == 0x58ec480, 'book slot')
        check(ins[0x1b02].mnemonic == 'je' and ins[0x1b02].op_str == hex(a+0x1ba0),
              'join after slot')
        check(call(ins, 0x1bcc) == call(ins, 0x1c00) == settle, 'journal')
        check(call(ins, 0x1c38) == START, 'wrapper caller')
        path = [(i.mnemonic, i.op_str) for o, i in ins.items() if 0x1c05 <= o < 0x1c38]
        check(path == [
            ('mov', 'r14, qword ptr [rsp + 0x200]'), ('lea', 'rsi, [rsp + 0x208]'),
            ('movabs', 'rax, 0x8000000000000000'), ('cmp', 'r14, rax'),
            ('mov', 'rdx, qword ptr [rsp + 0x78]'), ('jne', hex(a+0x1cd5)),
            ('lea', 'rdi, [rsp + 0xf0]'), ('mov', 'rcx, r12')], 'sentinel branch')
        check(ins[0x1c3d].op_str == 'ebp, word ptr [rsp + 0xf0]', 'tag consumer')
        print(f'caller {a:#x} slot +1ae4 journal {settle:#x} sentinel eq -> {a+0x1c38:#x} '
              f'ne -> {a+0x1cd5:#x} tag read +1c3d')


def placements():
    pairs = []
    for a in PEERS:
        d = decoded(a, 104)
        check([d[o].op_str for o in (0x15, 0x2a, 0x2f, 0x34, 0x38)] == [
            'edi, 1', 'xmmword ptr [r15 + 0x18], xmm1', 'xmmword ptr [r15 + 8], xmm0',
            'dword ptr [r15 + 4], eax', 'word ptr [r15], 0xc8'], 'peer layout')
        check(d[0x5a].mnemonic == 'call', 'peer cleanup')
        pairs.append((call(d, 0x1a), rip(d[0x5a]), call(d, 0x63)))
    check(pairs[0] == pairs[1], 'peer disagreement')
    helper, got, resume = pairs[0]
    prefix = list(md.disasm(data('.text', helper, 36), helper))
    check(prefix[5].op_str == 'rdi, 1' and prefix[6].mnemonic == 'jne'
          and prefix[7].op_str == 'rsi, qword ptr [rdx + 0x10]'
          and prefix[8].op_str == 'rbx, rsi' and prefix[9].mnemonic == 'jae', 'id bounds')
    check(helper in index and got >= elf.get_section_by_name('.got')['sh_addr'], 'peer targets')
    data('.got', got, 8)
    free, = [r['r_addend'] for r in elf.get_section_by_name('.rela.dyn').iter_relocations()
             if r['r_offset'] == got and r['r_info_type'] == 8]
    check(free == 0x635de30 and free in index, 'registered sdallocx')
    pltrel = elf.get_section_by_name('.rela.plt')
    slot, = [r['r_offset'] for r in pltrel.iter_relocations()
             if r['r_info_type'] == 7 and symbol(elf, pltrel, r) == '_Unwind_Resume']
    jmp = next(md.disasm(data('.plt', resume, 16), resume))
    check(jmp.mnemonic == 'jmp' and rip(jmp) == slot, 'resume JUMP_SLOT')
    print(f'peers {PEERS[0]:#x} {PEERS[1]:#x} id={helper:#x} GOT={got:#x} '
          f'RELATIVE={free:#x} PLT={resume:#x} JUMP_SLOT={slot:#x}')
    return helper, got, resume


def compare(raw, reloc, destinations, target, verbose=False):
    # Compare separate spans and computed ELF field values without editing code.
    check(len(raw) == len(target) == 113 and len(reloc) == 3, 'extent')
    pos = 0
    for (off, kind, name, add), dest, expected in zip(reloc, destinations, [
            (4, 'external_id'), (9, '_rjem_sdallocx'), (4, '_Unwind_Resume')]):
        check(kind == expected[0] and expected[1] in name and add == -4, 'symbol')
        check(pos <= off and raw[pos:off] == target[pos:off], 'instruction mismatch')
        field = struct.pack('<i', dest+add-(START+off))
        check(target[off:off+4] == field, 'placement mismatch')
        if verbose:
            print(f'+{off:#x} R_X86_64_{("PLT32" if kind == 4 else "GOTPCREL")} '
                  f'{name} {add} -> {dest:#x} field={field.hex()}')
        pos = off+4
    check(raw[pos:] == target[pos:], 'instruction mismatch')


def reject(reason, test):
    try:
        test()
    except ValueError as exc:
        check(str(exc) == reason, 'unexpected control failure')
        print('rejected', reason)
        return
    raise ValueError('control accepted')


image = Path('artifacts/node/115/hl-node').read_bytes()
check(hashlib.sha256(image).hexdigest() == TARGET, 'digest')
print('node115', TARGET)
elf = ELFFile(io.BytesIO(image))
hdr = elf.get_section_by_name('.eh_frame_hdr')
base, buf = hdr['sh_addr'], hdr.data()
check(buf[:4].hex() == '011b033b', 'header')
count, = struct.unpack_from('<I', buf, 8)
index = {base+x: base+y for x, y in struct.iter_unpack('<ii', buf[12:12+8*count])}
consumers()
dest = placements()
with tempfile.TemporaryDirectory(dir='work') as tmp:
    raw, rel, obj_frame, lsda = compile_wrap(Path(tmp))
print('object', raw.hex())
target = data('.text', START, 113)
compare(raw, rel, dest, target, True)
fde, pad = frame(START, 113)
check(fde[12:17] == obj_frame[12:17] and fde[21:] == obj_frame[21:], 'CFI')
check(len(lsda) == 12 and data('.gcc_except_table', pad, 12) == lsda
      and lsda.hex() == 'ffff010815105300254c0000', 'LSDA')
print(f'FDE {index[START]:#x} CFI={fde[21:].hex()} LSDA {pad:#x}={lsda.hex()}')
print(f'raw={sum(x==y for x,y in zip(raw,target))}/113 nonrel=101/101 placed=113/113')
bad = bytearray(target)
bad[0x59] ^= 1  # jle -> jg on cleanup
reject('instruction mismatch', lambda: compare(raw, rel, dest, bad))
reject('placement mismatch', lambda: compare(raw, rel, (dest[0]+16, *dest[1:]), target))
