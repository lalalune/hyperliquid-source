"""Static #115 negative controls for the L4 and zero-DEX collectors."""
import argparse
import io
import json
from pathlib import Path
import runpy
import struct

import capstone as cs
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
prior = runpy.run_path('research/work-items/RE-012-info-perp-collect-115/census.py')
require = prior['require']
place = prior['base']['place']
copy, panic, resume = (prior[k] for k in ['COPY', 'PANIC', 'RESUME'])
step = ('4next', 4, 0x229AC90)
cleanup = ('drop_in_place', 4, 0x22FACF0)
hint = ('size_hint', 4, 0x229B270)
CHAIN = [step, cleanup, hint, prior['ERROR'], prior['ALLOC'], copy, step, hint,
         prior['GROW'], cleanup, prior['ITEM'], cleanup, prior['VECTOR'], panic,
         prior['ITEM'], cleanup, resume, panic]


def side(folder):
    found = []
    for file in sorted(folder.glob('*.o')):
        elf = ELFFile(io.BytesIO(file.read_bytes()))
        for sym in elf.get_section_by_name('.symtab').iter_symbols():
            if sym['st_info']['type'] == 'STT_FUNC' and sym['st_size'] and '6levels17' in sym.name:
                sec = elf.get_section(sym['st_shndx'])
                require(sym['st_value'] == 0 and sym['st_size'] == sec.data_size, 'extent')
                found.append((elf, sec))
    result, = found
    return result


def block(raw, va, lo, hi):
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    ins = list(md.disasm(raw, va))
    require(sum(i.size for i in ins) == len(raw), 'incomplete decode')
    for i in ins:
        if (i.group(cs.CS_GRP_JUMP) or i.group(cs.CS_GRP_CALL)) and i.operands[0].type == cs.CS_OP_IMM:
            require(not va + lo < i.operands[0].imm < va + hi, 'interior branch')
    local = [i for i in ins if va + lo <= i.address < va + hi]
    require(b''.join(bytes(i.bytes) for i in local) == raw[lo:hi], 'instruction boundary')
    return local


def independent(ins):
    reads, writes = map(set, ins[-1].regs_access())
    for i in ins[:-1]:
        r, w = map(set, i.regs_access())
        if writes & (r | w) or reads & w or any(o.type == cs.CS_OP_MEM for o in i.operands):
            return False
    return True


def analyze(node, va, elf, sec, plan, lo, hi, expected, sites):
    raw, target = sec.data(), node.code(va)
    require(len(target) == len(raw) == (587 if va == 0x2379B70 else 720), 'FDE length')
    fields = []
    for reloc, (name, kind, dest) in zip(prior['relocs'](elf, sec.name), plan, strict=True):
        off, k, sym, add, _ = reloc
        require(name in sym and k == kind and add == -4 and raw[off:off+4] == bytes(4), 'RELA')
        require(off + 4 <= lo or off >= hi, 'relocation in reordered block')
        fields.append(dict(offset=off, kind=k, symbol=sym, addend=add, dest=hex(dest)))
    placed = place(va, raw, fields)

    def differences(buf):
        return [i for i, (a, b) in enumerate(zip(buf, target, strict=True)) if a != b]

    require(differences(placed) == expected, 'unexpected residual')
    for i, field in enumerate(fields):
        bad = fields.copy()
        bad[i] = dict(field, dest=hex(int(field['dest'], 16) + 1))
        require(differences(place(va, raw, bad)) != expected, 'wrong destination accepted')
    a, b = block(placed, va, lo, hi), block(target, va, lo, hi)
    require([i.mnemonic for i in a] == (['test', 'mov'] if len(raw) == 587 else
                                      ['test', 'setne', 'mov']), 'source sequence')
    require([i.bytes for i in b] == [a[-1].bytes] + [i.bytes for i in a[:-1]], 'order')
    require(independent(a), 'move dependency')
    if len(a) == 3:
        require(not independent(a[:2]), 'flags dependency missed')
    require(next(i.mnemonic for i in node.instructions(va) if i.address == va + hi) == 'je', 'branch')
    for caller, site in sites:
        instr = next(i for i in node.instructions(caller) if i.address == site)
        require((instr.mnemonic, instr.op_str) == ('call', hex(va)), 'caller')
    frame = prior['dex']['exact_frame'](node, elf, sec, va)
    print(hex(va), 'bytes', len(raw), 'raw equal', len(raw)-len(differences(raw)),
          'fields', len(fields), 'residual', expected, 'unmatched')
    return dict(start=va, callers=sites, symbol=sec.name, frame=node.frame(va), exceptions=frame,
                raw=raw.hex(), target=target.hex(), placed=placed.hex(), residual=expected,
                fields=fields, source_order=[i.mnemonic+' '+i.op_str for i in a])


def census(folder):
    node = prior['q']['Image'](prior['q']['NODE'])
    out = []
    for va, dest, caller, first, second in [
        (0x22EF4C0, 0x23DB9B0, 0x23DCD80, 0x23DCDA9, 0x23DCDC8),
        (0x22EF790, 0x23DBE90, 0x23DC4E0, 0x23DC509, 0x23DC52B),
    ]:
        ins = {i.address - va: (i.mnemonic, i.op_str) for i in node.instructions(va)}
        advance = hex(va + 0x120)
        for at, op, args in [
            (0x53, 'je', hex(va + 0x59)),
            (0x55, 'mov', 'r8, qword ptr [rcx + 0x18]'),
            (0x193, 'cmp', 'dword ptr [rdx], 1'),
            (0x196, 'jne', advance),
            (0x198, 'mov', 'r12, qword ptr [rdx + 8]'),
            (0x1A0, 'imul', 'rdi, r14, 0xc8'),
            (0x1C6, 'je', advance),
            (0x1CC, 'cmp', 'r12, qword ptr [r15 + 0x90]'),
            (0x1D3, 'jae', advance),
            (0x1E0, 'imul', 'rax, r12, 0x110'),
            (0x1E7, 'cmp', 'dword ptr [rdx + rax], 2'),
            (0x1EB, 'je', advance),
            (0x1F4, 'mov', 'rbx, qword ptr [rdx + 0x10]'),
            (0x1F8, 'mov', 'r12, qword ptr [rdx + 0x18]'),
            (0x1FC, 'mov', 'eax, dword ptr [rdx + 0x108]'),
            (0x209, 'movups', 'xmm0, xmmword ptr [rdx + 0xf8]'),
            (0x220, 'call', hex(dest)),
        ]:
            require(ins[at] == (op, args), 'side boundary ' + hex(va + at))
        plan = [copy, ('tree_next', 4, 0x2389AF0), ('6render', 4, dest), ('grow_one', 9, 0x64E4F68),
                ('drop_in_place', 4, 0x230AF10), panic, ('drop_in_place', 4, 0x2314E30), resume, panic]
        out.append(analyze(node, va, *side(folder/'side'), plan, 73, 83,
                           [73, 74, 76, 77, 78, 79, 80, 81, 82], [(caller, first), (caller, second)]))
    obj = prior['dex']['prior']['objects'](folder/'chain')
    owner, single = prior['resolve'](obj, 'single')
    _, chained = [r for r in prior['relocs'](owner, single.name) if 'SpecFromIterNested' in r[2]]
    out.append(analyze(node, 0x2379B70, *prior['resolve'](obj, chained[2], owner), CHAIN,
                       165, 173, list(range(166, 173)), [(0x2C6F300, 0x2C6F4E5)]))
    bindings = prior['base']['bindings'](node)
    elf = ELFFile(io.BytesIO(node.data))
    dyn = elf.get_section_by_name('.rela.dyn').data()
    extra = {0x64E4F68: 0x59623F0, 0x64DF4C0: 0x1680CAB, 0x64EFA28: 0x5CAD7B0}
    slots = {a: (k, v) for a, k, v in struct.iter_unpack('<QQq', dyn) if a in extra}
    require(slots == {a: (8, v) for a, v in extra.items()}, 'growth, panic and personality')
    imports = bindings['imports']
    refs = {hex(a): hex(v) for a, v in extra.items()}
    for key in ['0x64df480', '0x64df498']:
        refs[key] = bindings['relative'][key]
    for row in out:
        for field in row['fields']:
            if field['kind'] == 9:
                require(field['dest'] in refs or field['dest'] in imports, 'unaccounted GOT')
    result = dict(sha256=prior['q']['SHA'], imports=imports, slots=refs,
                  resume_stub=bindings['resume'], unmatched=out)
    return json.dumps(result, indent=2) + '\n'


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    result = census(args.directory)
    path = HERE/'gaps.json'
    if args.write:
        path.write_text(result)
    require(path.read_text() == result, 'evidence drift')
