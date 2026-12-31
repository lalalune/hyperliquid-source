"""RE-012 #3921. Cross-check two nested L4 maps and the order-tag split."""
import argparse
import io
import json
from pathlib import Path
import re
import runpy
import struct

import capstone as cs
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
prior = runpy.run_path('research/work-items/RE-012-info-l4-sides-115/census.py')
q, relocs = prior['q'], prior['relocs']
require, sha = q['require'], q['sha']
SPOT, PERP = 0x23DC4E0, 0x23DCD80
ROOTS = [(SPOT, 'spot', 2205, 2207), (PERP, 'perp', 2260, 2263)]


def callers(node, elf):
    text = elf.get_section_by_name('.text')
    b, v = text.data(), text['sh_addr']
    seen = []
    for hit in re.finditer(b'[\xe8\xe9]', b):
        i = hit.start()
        if i + 5 <= len(b):
            a = v + i + 5 + struct.unpack_from('<i', b, i+1)[0]
            if a in (SPOT, PERP):
                seen.append((v+i, a))
    expected = []
    for root in (0x2C6ECB0, 0x2C6EDC0):
        ops = {i.address-root: (i.mnemonic, i.op_str) for i in node.instructions(root)}
        require(ops[17] == ('cmp', 'rdx, 1') and ops[21] == ('jne', hex(root+74)), 'dispatch')
        require(ops[39] == ('lea', 'rsi, [rcx + rcx*8]') and ops[43] == ('shl', 'rsi, 5'), 'stride')
        lookup = 0x276E1A0 if root == 0x2C6ECB0 else 0x276E0D0
        require(ops[83] == ('call', hex(lookup)) and ops[88] == ('mov', 'r15, rax')
                and ops[151] == ('mov', 'rsi, r15'), 'perp book source')
        step = {i.address-lookup: (i.mnemonic, i.op_str) for i in node.instructions(lookup)}
        require(step[84] == ('cmp', 'rbx, rsi') and step[87] == ('jae', hex(lookup+157))
                and step[92] == ('lea', 'rax, [rbx + rbx*8]') and step[96] == ('shl', 'rax, 5')
                and step[100] == ('add', 'rax, qword ptr [r15 + 8]'), 'perp book stride')
        for off, a in ((67, SPOT), (157, PERP)):
            require(ops[off] == ('call', hex(a)), 'dispatcher call')
            expected.append((root+off, a))
    require(seen == expected, 'unexpected direct reference')
    return seen


def layout(ops):
    # Both ring halves and the split key/value arrays in each B-tree.
    facts = {}
    for op, value, count in [('imul', 112, 3), ('imul', 224, 3), ('imul', 88, 1),
                             ('imul', 216, 1), ('add', 0x3d0, 1), ('add', 0x60, 1),
                             ('imul', 200, 1), ('mov', 168, 1), ('mov', 200, 1)]:
        found = [i.address for i in ops if i.mnemonic == op and
                 i.operands[-1].type == cs.CS_OP_IMM and i.operands[-1].imm == value]
        require(len(found) == count, f'{op} {value}: {found}')
        facts[f'{op} {value}'] = found
    for disp in (0x4ac, 0x4ae, 0x4b0, 0x9a8, 0x9aa, 0x9b0):
        hits = [i.address for i in ops if any(o.type == cs.CS_OP_MEM and o.mem.disp == disp
                                              for o in i.operands)]
        require(len(hits) >= 1, 'node offset')
        facts[hex(disp)] = hits
    for field, op, pattern in [
        ('sides', 'lea', r'rcx, \[r\w+ \+ 0x(?:a8|c8)\]'),
        ('accounts', 'mov', r'rcx, qword ptr \[r\d+ \+ 0xe8\]'),
        ('orders', 'mov', r'rax, qword ptr \[r(?:cx|dx) \+ 0x20\]'),
        ('absent', 'mov', r'dword ptr \[rsp \+ 0x1[ab]0\], 0'),
        ('third', 'movups', r'xmmword ptr \[rax \+ 0x30\], xmm0'),
        ('length', 'mov', r'qword ptr \[rax \+ 0x40\], rcx'),
    ]:
        hits = [i for i in ops if i.mnemonic == op and re.fullmatch(pattern, i.op_str)]
        require(len(hits) == (2 if field == 'sides' else 1), 'missing '+field)
        facts[field] = [[i.address, i.op_str] for i in hits]
    require([v[1].split(' + ')[-1] for v in facts['sides']] == ['0xa8]', '0xc8]'], 'side order')
    return facts


def dispatch(ops, origins, normal, trailing):
    table = {i.address: i for i in ops}
    tests = [i for i in ops if i.mnemonic == 'cmp' and i.op_str.startswith('dword ptr [rdx],')]
    require([i.address for i in tests] == origins, 'tag test sites')
    markets = [i.address for i in ops if i.mnemonic == 'mov'
               and i.op_str.endswith('qword ptr [r15 + 0x110]')]
    require(len(markets) == 1, 'perpetual market')
    for test in tests:
        require(test.operands[1].imm == 2, 'tag value')
        branch = table[test.address+test.size]
        require(branch.mnemonic in ('je', 'jne'), 'tag branch')
        for tag in (0, 1, 2, 3, 0xffffffff):
            taken = (branch.mnemonic == 'je') == (tag == 2)
            pc = branch.operands[0].imm if taken else branch.address+branch.size
            path = []
            while pc not in (normal, trailing):
                ins = table[pc]
                require(ins.mnemonic in ('mov', 'movaps', 'lea', 'add'), 'unexpected edge')
                path.append((ins.mnemonic, ins.op_str))
                pc += ins.size
            require((pc == normal) == (tag == 2), 'renderer')
            require((('add', 'rdx, 8') in path) == (tag == 2), 'payload adjustment')
    return [i.address+i.size-1 for i in tests]


def unwind(node, va, obj, name, calls, split=False):
    frame = node.frame(va)
    raw = obj.get_section_by_name('.eh_frame').data()
    rel = [r[:4] for r in relocs(obj, '.eh_frame')]
    pc, = [o for o, k, n, a in rel if (k, n, a) == (2, '.text.'+name, 0)]
    start = pc - 8
    cie = pc - 4 - struct.unpack_from('<I', raw, pc-4)[0]
    require((cie+19, 2, 'DW.ref.rust_eh_personality', 0) in rel and
            raw[cie+19:cie+23] == bytes(4), 'personality')
    linked = raw[cie:cie+19]+struct.pack('<i', 0x64EFA28-frame['cie']-19)+raw[cie+23:cie+32]
    require(linked == node.read(frame['cie'], 32, '.eh_frame'), 'CIE')
    fde = raw[start:start+4+struct.unpack_from('<I', raw, start)[0]]
    require(int.from_bytes(fde[12:16], 'little') == obj.get_section_by_name('.text.'+name).data_size,
            'source FDE extent')
    table = '.gcc_except_table.'+name
    require((pc+9, 2, table, 0) in rel and fde[8:12] == fde[17:21] == bytes(4), 'FDE references')
    lsda = obj.get_section_by_name(table).data()
    target = node.read(frame['lsda'], 92, '.gcc_except_table')
    require(len(lsda) == len(target) and (lsda == target) == (split and va == PERP), 'LSDA difference')
    require(lsda[:2] == bytes([255, 155]), 'encoding')
    i = q['uleb'](lsda, 2, len(lsda))[1]
    require(lsda[i] == 1, 'call table')
    n, i = q['uleb'](lsda, i+1, len(lsda))
    end = i+n
    sites = []
    while i < end:
        row = []
        for _ in range(4):
            value, i = q['uleb'](lsda, i, end)
            row.append(value)
        sites.append(row)
    require(i == end, 'end of call table')
    land = prior['base']['landing']
    pads = [(land(sites, a) or (0, 0))[0] for a in calls]
    require(pads[0] == 0 and pads[1] != 0 and pads[-13 if split else -12] != 0 and
            pads[3] != 0 and len({pads[1], pads[3], pads[-13 if split else -12]}) == 3, 'cleanup paths')
    if va == PERP:
        require(pads[3] == pads[4], 'renderers share cleanup')
    extra = 4 if split and va == SPOT else 0
    require(len(sites) == 14 and len(fde) == 84 + extra and fde[16] == 4, 'unwind shape')
    require(fde[84:] == bytes(extra), 'FDE padding')
    diff = [i for i, (x, y) in enumerate(zip(fde[21:84], node.cfi(va), strict=True)) if x != y]
    expected = [35] if va == SPOT else ([] if split else [20, 35, 59])
    require(diff == expected, 'CFI differences '+repr(diff))
    if split and va == PERP:
        placed = bytearray(fde)
        struct.pack_into('<I', placed, 4, frame['fde']+4-frame['cie'])
        struct.pack_into('<i', placed, 8, va-frame['fde']-8)
        struct.pack_into('<i', placed, 17, frame['lsda']-frame['fde']-17)
        require(placed == node.read(frame['fde'], 84, '.eh_frame'), 'placed FDE')
    return dict(cfi_differences=diff, cie=linked.hex(), source_fde=fde.hex(), target_fde=node.read(frame['fde'], 84,
                '.eh_frame').hex(), source_table=lsda.hex(), target_table=target.hex(),
                source_sites=sites, source_calls=calls, source_pads=pads)


def compiled(folder, name, shared_test=False, split=False):
    section = '.text.' + name
    objects = [ELFFile(io.BytesIO(p.read_bytes())) for p in sorted(folder.glob('*.o'))]
    obj, = [e for e in objects if e.get_section_by_name(section)]
    sec = obj.get_section_by_name(section)
    sym, = obj.get_section_by_name('.symtab').get_symbol_by_name(name)
    require(sym['st_info']['type'] == 'STT_FUNC' and sym['st_value'] == 0 and
            obj.get_section(sym['st_shndx']).name == section and sym['st_size'] == sec.data_size,
            'complete symbol')
    refs = [list(r[:4]) for r in relocs(obj, section)]
    raw = sec.data()
    ops = list(q['MD'].disasm(raw, 0))
    require(sum(i.size for i in ops) == len(raw), 'short decode')
    calls = [i for i in ops if i.mnemonic == 'call']
    require(len(refs) == len(calls)+4, 'call and Location counts')
    roles = ['6levels', '6levels', 'memcpy']
    perp_roles = ['6normal', '6active'] if shared_test else ['6active', '6normal']
    roles += perp_roles if name == 'perp' else ['6render']
    roles += ['memcpy', 'grow_one'] + ['unwrap_failed']*4
    roles += ['ptr140drop', 'ptr40drop', 'panic_in_cleanup', 'ptr140drop', 'ptr161drop',
              '_Unwind_Resume', 'panic_in_cleanup']
    if split:
        roles.insert(-6, 'panic_in_cleanup')
    fields = {off: (kind, symbol, addend) for off, kind, symbol, addend in refs}
    for i, role in zip(calls, roles, strict=True):
        field = i.address+i.size-4
        kind, symbol, addend = fields[field]
        require(kind == (4 if i.size == 5 else 9) and role in symbol and addend == -4
                and raw[field:field+4] == bytes(4), 'call binding')
    return raw, ops, refs, obj, [i.address for i in calls], {role: i.address for role, i in zip(roles, calls)}


def targets(node, va):
    ops = node.instructions(va)
    calls = {}
    for i in ops:
        if i.mnemonic != 'call':
            continue
        arg = i.operands[0]
        if arg.type == cs.CS_OP_IMM:
            calls[i.address] = arg.imm
        else:
            require(arg.mem.base == cs.x86.X86_REG_RIP, 'indirect call')
            calls[i.address] = i.address+i.size+arg.mem.disp
    side = 0x22EF790 if va == SPOT else 0x22EF4C0
    expected = [side, side, 0x64DF508]
    expected += [0x23E02C0] if va == SPOT else [0x23DE9F0, 0x23DDD90]
    expected += [0x64DF508, 0x64E4F68] + [0x64DF830]*4
    expected += [0x2314E30, 0x64DF4C0, 0x2437740, 0x64DF4C0, 0x243ACD0, 0x242AFF0,
                 0x63F0A50, 0x64DF4C0]
    require(list(calls.values()) == expected, 'target call order')
    sites = node.sites(va)[0]
    offsets = [a-va for a in calls]
    landing = prior['base']['landing']
    require(landing(sites, offsets[1]) == (offsets[-8]-11, 0), 'second side')
    for k in ([3] if va == SPOT else [3, 4]):
        require(landing(sites, offsets[k]) == (offsets[-4]-8, 0), 'renderer cleanup')
    require(landing(sites, offsets[-13]) == (offsets[-6]-11, 0), 'growth cleanup')
    return ops, calls, sites


def verify(path):
    node = q['Image'](q['NODE'])
    elf = ELFFile(io.BytesIO(node.data))
    expected = {0x64EFA28: 0x5CAD7B0, 0x64DF4C0: 0x1680CAB, 0x64E4F68: 0x59623F0}
    dyn = elf.get_section_by_name('.rela.dyn').data()
    slots = {a: v for a, k, v in struct.iter_unpack('<QQq', dyn) if k == 8 and a in expected}
    require(slots == expected, 'personality, panic, grow')
    result = dict(sha256=q['SHA'], direct=callers(node, elf), slots=slots, unmatched=[])
    for va, name, n, size in ROOTS:
        raw, ops, refs, obj, source_calls, roles = compiled(path/'main', name)
        bad, *_ = compiled(path/'control', name)
        code = node.code(va)
        require(len(code) == n and len(raw) == len(bad) == size, 'extent')
        target, calls, sites = targets(node, va)
        t = dispatch(target, [0x23DD47D], 0x23DD49E, 0x23DD4C3) if va == PERP else []
        edits = dispatch(ops, [0x573, 0x725], roles['6normal'], roles['6active']) if va == PERP else []
        require([i for i in range(size) if raw[i] != bad[i]] == edits and
                all(bad[i] == 1 for i in edits), 'wrong tag control')
        negative = []
        for at in t + [i.address+i.size-1 for i in target if i.mnemonic == 'imul'
                       and i.operands[-1].imm in (88, 112, 216, 224, 200)]:
            changed = bytearray(code)
            changed[at-va] ^= 1
            altered = list(q['MD'].disasm(changed, va))
            try:
                if at in t:
                    dispatch(altered, [0x23DD47D], 0x23DD49E, 0x23DD4C3)
                else:
                    layout(altered)
            except (ValueError, AssertionError, RuntimeError):
                negative.append(at)
            else:
                raise ValueError('undetected operand mutation')
        alternative, alt_ops, alt_refs, _, _, alt_roles = compiled(path/'placement', name, True)
        require(len(alternative) == (2191 if va == SPOT else 2264), 'placement control extent')
        alt_tests = dispatch(alt_ops, [0x705], alt_roles['6normal'], alt_roles['6active']) if va == PERP else []
        placement = dict(raw=alternative.hex(), relocations=alt_refs, test_immediates=alt_tests)
        print(name, 'placement control', len(alternative), 'tag tests', len(alt_tests), 'unmatched')
        metadata = unwind(node, va, obj, name, source_calls)
        print(hex(va), name, 'symbol', size, 'FDE', n, len(source_calls), 'object calls,',
              len(calls), 'target sites, rejected', len(negative), 'changes, unmatched')
        result['unmatched'].append(dict(start=va, name=name, frame=node.frame(va), target=code.hex(),
            unwind=metadata, sites=sites, calls=calls,
            target_layout=layout(target),
            source_layout=layout(ops), raw=raw.hex(), relocations=refs, control_sha256=sha(bad),
            control_offsets=edits, rejected=negative, placement_control=placement))
    return json.dumps(result, indent=2, sort_keys=True)+'\n'


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('build', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    output = verify(args.build)
    record = HERE/'comparison.json'
    if args.write:
        record.write_text(output)
    require(record.read_text() == output, 'comparison drift')
