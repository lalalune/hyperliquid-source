"""Offline RE-011 selector placement. The search receives no target text."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from x86_115 import Image, BINARY

F = 0x143e0e0
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
LOWER = 0x141cc40
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def digest(b):
    return hashlib.sha256(b).hexdigest()


def relocations(elf, name):
    rel = elf.get_section_by_name('.rela' + name)
    syms = elf.get_section(rel['sh_link'])
    for r in rel.iter_relocations():
        sym = syms.get_symbol(r['r_info_sym'])
        dest = sym.name or elf.get_section(sym['st_shndx']).name
        row = (r['r_offset'], r['r_info_type'], dest, r['r_addend'])
        print(name, *row)
        yield row


def compile_selector():
    rust = ['rustc', '+1.95.0']
    print(subprocess.check_output(rust + ['-V'], text=True).strip(),
          'capstone', cs.__version__, 'pyelftools', elftools.__version__)
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as d:
        path = Path(d) / 'selector.o'
        subprocess.run(rust + ['--target', 'x86_64-unknown-linux-gnu', '-O',
                       '--crate-type', 'lib', '--crate-name', 'node115_block_number_text',
                       '--emit=obj', 'src/node115-block-number-text/src/lib.rs',
                       '-o', path], cwd=ROOT, check=True)
        with path.open('rb') as file:
            elf = ELFFile(file)
            section, = [s for s in elf.iter_sections()
                        if s.name.startswith('.text.') and 'parse_number_text' in s.name]
            data = '.rodata.' + section.name[6:]
            code = section.data()
            print('fresh', len(code), code.hex())
            calls = list(relocations(elf, section.name))
            cells = list(relocations(elf, data))
            assert elf.get_section_by_name(data).data() == bytes(24)
            assert calls[1] == (42, 2, data, -4)
            assert len(cells) == 6
            for i, (pos, kind, sym, add) in enumerate(cells):
                assert (pos, kind, sym) == (4*i, 2, section.name)
            return [add-pos for pos, _, _, add in cells], calls[0][2], code


def locate(data, va, cases):
    # At base B the signed cell at B+i equals F + A - (B+i).
    wanted = F + cases[0] - va
    return [va+4*i for i, (v,) in enumerate(struct.iter_unpack('<i', data), start=0)
            if v + 4*i == wanted and 4*i+24 <= len(data)
            and all(w + va + 4*i == F+c for w, c in
                    zip(struct.unpack_from('<6i', data, 4*i), cases))]


def check_cfg(code, cases):
    ins = {i.address: i for i in md.disasm(code, 0)}
    assert sum(i.size for i in ins.values()) == len(code)
    assert set(cases) <= ins.keys()
    assert [ins[x].mnemonic for x in (29, 33, 37, 39, 46, 50, 53)] == [
        'lea', 'cmp', 'ja', 'lea', 'movsxd', 'add', 'jmp']
    assert ins[29].disp == -4 and ins[33].operands[1].imm == 5
    assert ins[37].operands[0].imm == cases[1]
    for i in ins.values():
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
            assert i.operands[0].imm in ins


def main():
    cases, lower_name, fresh = compile_selector()
    check_cfg(fresh, cases)
    blob = BINARY.read_bytes()
    if digest(blob) != SHA:
        raise ValueError('wrong #115 ELF')
    print('node115', SHA)
    image = Image(blob)
    ro = image.named['.rodata']
    va = ro['address']
    assert va % 4 == 0
    data = blob[ro['offset']:ro['offset'] + ro['size']//4*4]
    base, = locate(data, va, cases)
    print('unique aligned .rodata', hex(base), 'offsets', cases)
    broken = bytearray(data)
    broken[base-va+20] ^= 1
    assert data[base-va:base-va+24] != broken[base-va:base-va+24]
    print('table bytes', data[base-va:base-va+24].hex())
    assert not locate(broken, va, cases)
    print('rejected corrupted finalized cell (bit 0)')
    census = HERE.parent / 'RE-002-node115-thinlto-std-vendor-census'
    prior = HERE.parent / 'RE-002-node115-thinlto-external-slots-link'
    row = json.loads((census / 'census.json').read_text())['records'][12]
    assert row['start'] == F and row['end'] == F+581
    off = row['source_offset']
    body = (census / 'bodies.bin').read_bytes()[off:off+581]
    assert digest(body) == row['source_body_sha256']
    check_cfg(body, cases)
    print('census', row['symbol'], body.hex())
    bindings = json.loads((prior / 'bindings.json').read_text())
    slots = {sym: slot for kind, sym, slot in bindings['bindings'] if kind == 9}
    free = '_rjem_sdallocx'
    objects = json.loads((prior / 'external-symbols.json').read_text())
    member, = [m for obj in objects if obj['object'] == row['cgu']
               for m in obj['members'] if m['record'] == 12]
    assert member['external'] == [[15, 9, lower_name, -4], [225, 9, free, -4]]
    relative = image.relative()
    assert relative[slots[lower_name]] == LOWER
    assert relative[slots[free]] == bindings['allocator'][free]
    for addr in (F, LOWER, relative[slots[free]], 0x26e9e00):
        print('FDE', *map(hex, image.exact_fde(addr)))
    assert image.exact_fde(F)[1] == F+581
    assert image.exact_fde(LOWER)[1] == LOWER+3233
    # Evaluate S+A-P on the original three RELA holes, leaving all other bytes intact.
    fields = [(9, slots[lower_name]), (2, base), (9, slots[free])]
    parts = []
    cursor = 0
    for r, (kind, dest) in zip(row['relocations'], fields, strict=True):
        pos = r['offset']
        assert (r['kind'], r['width'], r['addend']) == (kind, 4, -4)
        assert body[pos:pos+4] == bytes(4)
        word = struct.pack('<i', dest+r['addend']-(F+pos))
        print('RELA', pos, kind, r['addend'], hex(dest), word.hex())
        parts.extend([body[cursor:pos], word])
        cursor = pos+4
    predicted = b''.join(parts+[body[cursor:]])
    old = (prior / 'linked-code.bin').read_bytes()[4177:4177+581]
    assert digest(old) == 'fca62ba1a27e8e207491a30daeb0aeb83ef0f5aa9214d8ef728733a630f7a715'
    target = blob[image.offset(F):image.offset(F)+581]
    diff = [i for i in range(581) if old[i] != target[i]]
    assert diff == [42, 43, 44, 45] and predicted == target
    print('before', diff, 'after 581/581 no mask', digest(predicted))
    assert bytes.fromhex((HERE / 'linked.hex').read_text()) == predicted
    for addr, dest in [(0x26e9e42, F), (F+13, LOWER), (F+223, relative[slots[free]])]:
        i = next(md.disasm(blob[image.offset(addr):image.offset(addr)+6], addr))
        assert i.bytes[:2] == b'\xff\x15'
        slot = addr+i.size+i.disp
        assert relative[slot] == dest
        print(hex(addr), i.mnemonic, i.op_str, hex(slot), '->', hex(dest))
    ins = {i.address: i for i in md.disasm(target, F)}
    for offset in [29, 33, 37, 39, 46, 50, 53] + cases:
        i = ins[F+offset]
        print(hex(i.address), i.mnemonic, i.op_str)


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('assertions required')
    main()
