"""Compile independent Rust twice and compare whole sections without normalization."""
from hashlib import sha256
import subprocess

import capstone as cs
from capstone import x86_const as reg
from elftools.elf.elffile import ELFFile

from replay import HERE, ROOT, MEMCPY

RUST = ['rustc', '+1.95.0', '--edition=2021']
BUILD = RUST + [
    '--crate-name', 'inlined', '--crate-type=staticlib', '-Copt-level=3',
    '-Coverflow-checks=yes', '-Cembed-bitcode=yes', '-Crelocation-model=pie',
    '-Clto=thin', '-Ccodegen-units=16', '-Csave-temps', '-Cpanic=unwind']
SOURCE = str((HERE / 'model.rs').relative_to(ROOT))
ENTRIES = {'step': 0x23f5460, 'build_leg': 0x22efec0}
LINKS = [
    (0x73, 9, 'position', 0x64e4e80),
    (0xe4, 4, '6charge17h', 0x2bc0050),
    (0x158, 9, '_rjem_malloc', 0x64df480),
    (0x175, 9, 'memcpy', MEMCPY),
    (0x20a, 4, 'drop_in_place$LT$inlined..Failure$GT$', 0x2308120),
    (0x299, 9, '_rjem_malloc', 0x64df480),
    (0x2b6, 9, 'memcpy', MEMCPY),
    (0x3b1, 9, 'raw_vec12handle_error', 0x64df498),
]
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True


def digest(data):
    return sha256(data).hexdigest()


def raw(img, start, size):
    pos = img.offset(start)
    assert img.offset(start + size - 1) == pos + size - 1
    return img.blob[pos:pos + size]


def dis(data, addr):
    rows = list(MD.disasm(data, addr))
    assert sum(i.size for i in rows) == len(data)
    return rows


def extract(directory):
    subprocess.run(BUILD + [SOURCE, '--out-dir', str(directory)], cwd=ROOT, check=True)
    found = {}
    for p in sorted(directory.glob('inlined.inlined.*.rcgu.o')):
        with p.open('rb') as handle:
            elf = ELFFile(handle)
            for sec in elf.iter_sections():
                name = next((s for s in ENTRIES if sec.name.startswith(
                    f'.text._ZN7inlined{len(s)}{s}17h')), None)
                if name is None:
                    continue
                assert name not in found
                data = sec.data()
                rels = elf.get_section_by_name('.rela' + sec.name)
                symbols = elf.get_section(rels['sh_link'])
                records = []
                for rel in rels.iter_relocations():
                    symbol = symbols.get_symbol(rel['r_info_sym'])
                    key = symbol.name or elf.get_section(symbol['st_shndx']).name
                    records.append([rel['r_offset'], rel['r_info_type'], rel['r_addend'], key])
                rows = dis(data, 0)
                found[name] = dict(section=sec.name, data=data.hex(), length=len(data),
                                   sha256=digest(data), instructions=len(rows),
                                   calls=sum(i.mnemonic == 'call' for i in rows),
                                   relocations=records)
    assert set(found) == set(ENTRIES)
    return found


def compare_leg(data, target, relocations):
    # For each difference, prove it occurs in a genuine relocation or
    # a specific stack operand. No stack, register or branch masks.
    base = ENTRIES['build_leg']
    assert len(data) == len(target) == 949
    left, right = dis(target, base), dis(data, base)
    assert len(left) == len(right) == 194
    slots = []
    calls = []
    raw_changes = [k for k, (a, b) in enumerate(zip(target, data)) if a != b]
    observed = set()
    assert len(relocations) == len(LINKS)
    for i, j in zip(left, right):
        assert i.address == j.address and i.size == j.size and i.mnemonic == j.mnemonic
        offset = i.address - base
        differences = {k for k, pair in enumerate(zip(i.bytes, j.bytes)) if pair[0] != pair[1]}
        observed.update(k + offset for k in differences)
        if i.mnemonic == 'call':
            off, kind, name, dest = LINKS[len(calls)]
            roff, rkind, addend, symbol = relocations[len(calls)]
            assert (roff, rkind, addend) == (off, kind, -4)
            assert (name in symbol if kind == 4 or 'handle_error' in name else name == symbol)
            if kind == 4:
                assert i.operands[0].type == reg.X86_OP_IMM and i.operands[0].imm == dest
                field, size = i.imm_offset, i.imm_size
            else:
                assert i.operands[0].mem.base == reg.X86_REG_RIP
                assert i.address + i.size + i.disp == dest
                field, size = i.disp_offset, i.disp_size
            assert field + offset == off and size == 4
            assert data[off:off + size] == bytes(size)
            assert differences and differences <= set(range(field, field + size))
            calls.append([hex(i.address), hex(off), hex(dest), kind, name])
        elif differences:
            assert len(i.operands) == len(j.operands) == 2
            for row in (i, j):
                ops = [o for o in row.operands if o.type == reg.X86_OP_MEM]
                assert len(ops) == 1 and ops[0].mem.base == reg.X86_REG_RSP
                assert not ops[0].mem.index
                # Capstone 5 reports disp_size=2 for 66 81 bc 24 disp32 imm16.
                # Verify ModRM mod=10 and SIB [rsp], then check the actual 4 bytes.
                assert row.modrm >> 6 == 2 and row.sib == 0x24
                assert row.bytes[row.disp_offset:row.disp_offset+4] == row.disp.to_bytes(4, 'little')
                assert differences <= set(range(row.disp_offset, row.disp_offset + 4))
                assert 0x90 <= row.disp < 0x100 or 0x110 <= row.disp < 0x180
            assert abs(i.disp - j.disp) == 0x80 and 0xd0 <= offset < 0x20a
            slots.append([hex(i.address), i.mnemonic, i.op_str, j.op_str])
    assert set(raw_changes) == observed and len(calls) == 8 and len(slots) == 18
    return dict(different_offsets=raw_changes, raw_equal=len(data) - len(raw_changes),
                call_fields=calls, stack_instructions=slots)


def build(img, directory):
    first = extract(directory / 'first')
    second = extract(directory / 'second')
    assert first == second
    for name, item in first.items():
        start = ENTRIES[name]
        target = raw(img, start, img.exact_fde(start)[1] - start)
        data = bytes.fromhex(item['data'])
        if name == 'build_leg':
            item['comparison'] = compare_leg(data, target, item['relocations'])
            # Negative controls independently change an opcode, an actual
            # relocation field, an ordinary stack operand and a target slot.
            for pos in (0, 0x73, 0x58, 0xdf):
                corrupt = bytearray(data)
                corrupt[pos] ^= 1
                try:
                    compare_leg(corrupt, target, item['relocations'])
                except AssertionError:
                    continue
                raise AssertionError(('missed object corruption', hex(pos)))
        else:
            assert len(data) != len(target)
            item['comparison'] = 'different_extent'
        print('rust', name, len(data), 'bytes', item['instructions'], 'instructions',
              item['calls'], 'calls', len(item['relocations']), 'relocations', item['sha256'])
    print('constructor raw equality', first['build_leg']['comparison']['raw_equal'],
          '/ 949, 8 call relocations, 18 differing stack operands, object controls 4/4')
    return first
