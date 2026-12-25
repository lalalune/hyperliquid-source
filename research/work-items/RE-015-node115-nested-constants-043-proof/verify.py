"""Compare the two Chain Debug trait objects, without running either ELF."""
import hashlib
import io
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone
import elftools
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import CallFrameInfo, FDE
from elftools.dwarf.structs import DWARFStructs

DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
APP = "src/global-constants/identity/chain_debug/app/Cargo.toml"
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True


class Image:
    def __init__(self, path):
        raw = Path(path).read_bytes()
        self.digest = hashlib.sha256(raw).hexdigest()
        self.elf = ELFFile(io.BytesIO(raw))
        assert self.elf['e_machine'] == 'EM_X86_64'
        self.sections = {}
        for section in self.elf.iter_sections():
            if section.name in ('.text', '.rodata', '.data.rel.ro'):
                self.sections[section.name] = section['sh_addr'], section.data()
        self.relative = {}
        for slot, info, value in struct.iter_unpack('<QQq', self.elf.get_section_by_name('.rela.dyn').data()):
            if info == 8:
                assert slot not in self.relative
                self.relative[slot] = value

    def read(self, name, va, size):
        base, data = self.sections[name]
        assert 0 <= va - base <= len(data) - size
        return data[va-base:va-base+size]

    def code(self, va, size):
        raw = self.read('.text', va, size)
        ins = {i.address: i for i in md.disasm(raw, va)}
        assert sum(i.size for i in ins.values()) == size
        return ins

    def fde(self, va, size, record):
        sec = self.elf.get_section_by_name('.eh_frame')
        frames = CallFrameInfo(io.BytesIO(sec.data()), sec['sh_size'], sec['sh_addr'],
                               DWARFStructs(True, 32, 8), for_eh_frame=True)
        entry = frames._parse_entry_at(record - sec['sh_addr'])
        assert isinstance(entry, FDE)
        assert (entry['initial_location'], entry['address_range']) == (va, size)
        print(f'FDE {record:#x} -> {va:#x}+{size}')
        return self.code(va, size)

    def reloc(self, section, addr, kind):
        rels = self.elf.get_section_by_name('.rela' + section)
        r, = [r for r in rels.iter_relocations() if r['r_offset'] == addr]
        assert r['r_info_type'] == kind
        sym = self.elf.get_section(rels['sh_link']).get_symbol(r['r_info_sym'])
        print(f'{section} {addr:#x} R_X86_64_{ "PC32" if kind == 2 else "64" } '
              f'S={sym["st_value"]:#x} A={r["r_addend"]:#x}')
        return sym['st_value'] + r['r_addend'] + (4 if kind == 2 else 0)


def rip(i):
    assert i.mnemonic == 'lea' and i.operands[1].mem.base == capstone.x86.X86_REG_RIP
    return i.address + i.size + i.disp


def check_slot(obj, va, width, expected):
    raw = obj.read('.data.rel.ro', va, 32)
    assert struct.unpack('<4Q', raw) == (0, width, width, 0), 'layout'
    assert [p for p in obj.relative if va <= p < va+32] == [va+24]
    assert obj.relative[va+24] == expected, 'method'
    return raw


def names(obj, lengths, pointers):
    sizes = struct.unpack('<4Q', obj.read('.rodata', lengths, 32))
    values = [obj.read('.rodata', obj.relative[pointers+8*n], size)
              for n, size in enumerate(sizes)]
    assert values == [b'Local', b'Sandbox', b'Testnet', b'Mainnet']
    print(f'{lengths:#x} {pointers:#x}', *[v.decode() for v in values])


def callers(node):
    gossip = node.fde(0x5656a20, 462, 0xf8ba1c)
    wrapper = node.fde(0x5a5d3b7, 51, 0xfc49e4)
    for code in (gossip, wrapper):
        for i in code.values():
            if i.group(capstone.CS_GRP_JUMP):
                assert i.operands[0].imm in code and i.address > 0x5656b40
        print('calls', ' '.join(hex(i.address) for i in code.values() if i.mnemonic == 'call'))
    assert list(gossip.values())[-1].mnemonic == 'ret'
    for addr, expected in {
        0x5656a39: 'lea rdx, [rdi + 0x42]',
        0x5656a71: 'lea r12, [rsp + 0x38]',
        0x5656a76: 'mov qword ptr [rsp + 0x38], rdx',
        0x5656a82: 'mov qword ptr [rsp + 0x40], rax',
        0x5656b32: 'mov edx, 5',
        0x5656b3a: 'mov rcx, r12',
        0x5656b3d: 'mov r8, r13',
        0x5656b40: 'call r14',
    }.items():
        i = gossip[addr]
        assert i.mnemonic + ' ' + i.op_str == expected
    assert node.read('.rodata', rip(gossip[0x5656b2b]), 5) == b'chain'
    load = gossip[0x5656af6]
    assert load.op_str.startswith('r14, qword ptr [rip')
    assert node.relative[load.address+load.size+load.disp] == 0x167d950
    assert gossip[0x5656a7b].op_str.startswith('rax,')
    assert wrapper[0x5a5d3c9].op_str == 'qword ptr [r8], rsi'
    assert wrapper[0x5a5d3d1].op_str == 'qword ptr [rcx], rdx'
    assert wrapper[0x5a5d3d4].op_str.startswith('rdx,')
    assert wrapper[0x5a5d3db].op_str == 'rsi, r8'
    assert wrapper[0x5a5d3de].op_str == 'r8, rdx'
    call = wrapper[0x5a5d3e4]
    assert call.mnemonic == 'call' and call.address + call.size == 0x5a5d3ea
    assert node.relative[call.address+call.size+call.disp] == 0x1680d35
    for code, start, end in [(gossip, 0x5656a71, 0x5656a87), (gossip, 0x5656b2b, 0x5656b43),
                             (wrapper, 0x5a5d3b7, 0x5a5d3ea)]:
        print(f'{start:#x}', node.read('.text', start, end-start).hex())
    print('chain +0x42 -> field 0x167d950; paired references -> 0x1680d35')
    return rip(gossip[0x5656a7b]), rip(wrapper[0x5a5d3d4])


def compare(node, probe):
    slots = callers(node)
    assert slots == (0x64ab570, 0x64b8458)
    syms = probe.elf.get_section_by_name('.symtab')
    main, = [s for s in syms.iter_symbols() if s.name.startswith('_ZN10gconst_app4main')]
    root = probe.code(main['st_value'], main['st_size'])
    edges = [i for i in root.values() if i.mnemonic == 'lea' and
             i.operands[1].mem.base == capstone.x86.X86_REG_RIP and
             rip(i)+24 in probe.relative]
    assert len(edges) == 2
    for slot, edge, width, dest, frame, size, marker in zip(
            slots, edges, (1, 8), (0x564d360, 0x57d15b0), (0xf8b90c, 0xf93a54),
            (44, 47), ('gconst_gc..Chain', '$RF$T')):
        va = rip(edge)
        print('probe LEA', hex(edge.address), edge.bytes.hex())
        assert probe.reloc('.text', edge.address+edge.disp_offset, 2) == va
        method = probe.reloc('.data.rel.ro', va+24, 1)
        sym, = [s for s in syms.iter_symbols() if s['st_value'] == method and
                s['st_size'] == size and marker in s.name and 'Debug' in s.name]
        print(sym.name)
        raw = check_slot(node, slot, width, dest)
        assert raw == check_slot(probe, va, width, method)
        print(f'raw 32/32 {slot:#x} {va:#x} {raw.hex()}')
        print(f'RELATIVE +24 node={dest:#x} probe={method:#x}')
        target = node.fde(dest, size, frame)
        source = probe.code(method, size)
        lhs = node.read('.text', dest, size)
        rhs = probe.read('.text', method, size)
        print('node', lhs.hex(), 'probe', rhs.hex())
        diff = [n for n in range(size) if lhs[n] != rhs[n]]
        print('raw differing offsets', diff)
        fields = set()
        tables = []
        for i in source.values():
            if i.mnemonic != 'lea':
                continue
            off = i.address - method
            assert probe.reloc('.text', i.address+i.disp_offset, 2) == rip(i)
            assert i.disp_size == 4
            fields.update(range(off+i.disp_offset, off+i.disp_offset+4))
            tables.append((rip(target[dest+off]), rip(i)))
        assert len(fields) == 8 and set(diff) <= fields
        for obj, pair in zip((node, probe), zip(*tables)):
            names(obj, *pair)
        tail = list(target.values())[-1]
        assert tail.mnemonic == 'jmp' and tail.op_str == 'rcx'
        assert not any(i.group(capstone.CS_GRP_CALL) or i.group(capstone.CS_GRP_JUMP)
                       for i in list(target.values())[:-1])
        print('tail jmp rcx via writer +24')
    # Corrupt only the parsed dynamic relocation. All 32 on-disk bytes still agree.
    key = slots[0]+24
    old = node.relative[key]
    node.relative[key] = node.relative[slots[1]+24]
    try:
        check_slot(node, slots[0], 1, old)
    except AssertionError as exc:
        assert str(exc) == 'method'
        print('PASS rejected reference method in value vtable')
    else:
        raise AssertionError('accepted wrong method')
    finally:
        node.relative[key] = old


if __name__ == '__main__':
    if not __debug__:
        raise RuntimeError('assertions required')
    node = Image('artifacts/node/115/hl-node')
    assert node.digest == DIGEST
    print('node', node.digest, 'capstone', capstone.__version__, 'pyelftools', elftools.__version__)
    print(subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip())
    with tempfile.TemporaryDirectory(dir='work') as out:
        subprocess.run(['cargo', '+1.95.0', 'rustc', '--quiet', '--locked', '--offline',
                        '--release', '-j2', '--manifest-path', APP, '--target-dir', out,
                        '--', '-C', 'link-arg=-Wl,--emit-relocs'], check=True)
        compare(node, Image(Path(out)/'release/gconst_app'))
