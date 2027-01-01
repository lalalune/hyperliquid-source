"""RE-006 #3915. Whole row (negative) and price text (supporting) comparisons."""
import io
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
FMT = HERE.parent/'RE-006-i3915-trailing-text'
sys.path.insert(0, str(HERE.parent/'RE-006-i3915-slab-row'))
import compare_row as slab
from compare_row import NODE, SHA, check, fde_extents, frame_parts, linked_frame, sha, text, u32

ROW, DESC = 0x58ecac0, 0x5a22ef0
SPECS = {
    ROW: ('6normal17h', 1569, 1568,
          'lookup at char hash char integer join format hi bias scale alloc last purr scale '
          'describe scale children kind hi bias token unwrap token unwrap token unwrap spot1 '
          'bounds diff sub diff sub error vector abort free resume free resume'),
    DESC: ('8describe17h', 299, 299,
           'above below hi bias scale str amount template format token unwrap spot bounds diff sub')
}
LINKS = dict(slab.LINKS, describe=('8describe', 4, DESC))
DATA = dict(slab.DATA, template=(0x43697b, 12))
LOC = dict(slab.LOC)
CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
CS.detail = True


def build(read, rel, entries):
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        flags = ['rustc', '+1.95.0', '--edition', '2024', '-Copt-level=3', '-Coverflow-checks=yes']
        subprocess.run(flags+['-Crelocation-model=pie', '--crate-type=rlib', '-Cembed-bitcode=yes',
                              str(FMT/'amount.rs')], cwd=tmp, check=True)
        subprocess.run(flags+['-Crelocation-model=pic', '--crate-type=staticlib', '-Ccodegen-units=4',
                              '-Clto=thin', '-Csave-temps', '--extern', 'amount=libamount.rlib',
                              str(HERE/'trigger.rs')], cwd=tmp, check=True)
        objects = [ELFFile(io.BytesIO(p.read_bytes())) for p in sorted(Path(tmp).glob('trigger.*.rcgu.o'))
                   if p.name.startswith(('trigger.trigger.', 'trigger.amount.'))]
    selected = {}
    for a, (name, n, size, _) in SPECS.items():
        (o, s), = [(o, s) for o in objects for s in text.symbols(o).iter_symbols()
                   if name in s.name and s['st_info']['type'] == 'STT_FUNC' and s['st_shndx'] != 'SHN_UNDEF']
        sec = o.get_section(s['st_shndx'])
        check(sec.name == '.text.'+s.name and s['st_value'] == 0 and s['st_size'] == sec.data_size == size
              and entries[a]['end'] == a+n, 'function')
        selected[a] = o, s, sec
    result = {}
    for a, (o, s, sec) in selected.items():
        rows = []
        for r, role in zip(o.get_section_by_name('.rela'+sec.name).iter_relocations(),
                           SPECS[a][3].split(), strict=True):
            sym = text.symbols(o).get_symbol(r['r_info_sym'])
            name = text.name_of(o, sym)
            if role in LINKS:
                frag, _, dest, *slot = LINKS[role]
                check(frag in name, name)
                if slot:
                    check(rel[dest] == slot[0] and slot[0] in entries, role)
                elif role != 'resume':
                    check(dest in entries, role)
                if role == 'describe':
                    obj, z = text.definition(objects, o, sym)
                    check(obj is selected[DESC][0] and z['st_shndx'] == selected[DESC][1]['st_shndx']
                          and z['st_value'] == 0, 'wrong description')
            elif role in DATA:
                va, length = DATA[role]
                obj, z = text.definition(objects, o, sym)
                delta = r['r_addend']+4
                start = z['st_value']+delta
                check(obj.get_section(z['st_shndx']).data()[start:start+length]
                      == read('.rodata', va, length), role)
                dest = va-delta
            else:
                dest = LOC[role]
                file, line, col = text.source_location(objects, o, sym)
                length, l, c = struct.unpack('<QII', read('.data.rel.ro', dest+8, 16))
                check(Path(file).name == 'trigger.rs' and read('.rodata', rel[dest], length)
                      == b'l1/src/spot_meta.rs' and (l, c) == {
                          'token': (119, 33), 'diff': (1055, 9), 'spot1': (590, 25),
                          'spot': (590, 25)}[role], role)
                name += f'@trigger.rs:{line}:{col}'
            rows.append(dict(offset=r['r_offset'], symbol=name, role=role, dest=dest,
                             addend=r['r_addend'], kind=r['r_info_type']))
        result[a] = sec.data(), rows, frame_parts(o, s['st_shndx'])
    return result


def place(a, raw, rows):
    check(len(raw) == SPECS[a][2], 'extent')
    blob = bytearray(raw)
    prev = 0
    for role, r in zip(SPECS[a][3].split(), rows, strict=True):
        i = r['offset']
        check(role == r['role'] and r['kind'] == (LINKS[role][1] if role in LINKS else 2)
              and r['addend'] == (4 if role == 'last' else -4) and i >= prev
              and blob[i:i+4] == bytes(4), role)
        struct.pack_into('<i', blob, i, r['dest']+r['addend']-a-i)
        prev = i+4
    return bytes(blob)


def decode(blob):
    ins = list(CS.disasm(blob, ROW))
    check(len(ins) == 313 and ins[-1].address+ins[-1].size == ROW+len(blob), 'decode')
    return ins


def compare_flow(ins, candidate):
    # Compare ordered operations, resolved RIP references and branch destinations.
    # Only the default-symbol construction and three reload pairs need
    # scheduling rules. Neither input byte stream is rewritten.
    index = {x.address: i for i, x in enumerate(ins)}
    names = []
    for i, x in enumerate(ins):
        op = x.op_str
        if x.mnemonic.startswith('j'):
            j = index[x.operands[0].imm]
            check(not 119 < j < 131 and j not in (194, 298, 308), 'branch inside rescheduled sequence')
            op = f'#{j}'
        elif 'rip' in op:
            dest = x.address+x.size+x.disp
            op = re.sub(r'rip [+-] 0x[0-9a-f]+', f'pc({dest:#x})', op)
        if candidate:
            mapping = {}
            if 10 <= i <= 213 or i == 269:
                mapping.update(r12='r13', r13='r12')
            if 92 <= i <= 144 and not 119 <= i < 131:
                mapping.update(r12='rdi', rdi='r8')
            if 286 <= i <= 310:
                mapping.update(r14='r15', r15='r14')
            op = re.sub(r'\br\w+\b', lambda m: mapping.get(m[0], m[0]), op)
            slots = {'10': '18', '18': '10', '48': '50', '50': '48'}
            op = re.sub(r'rsp \+ 0x(10|18|48|50)\]', lambda m: 'rsp + 0x'+slots[m[1]]+']', op)
        names.append((x.mnemonic+' '+op).strip())
    # Capacity and length are both 9. Object materializes length in r12d
    # before allocation and spills capacity later. Check both sequences.
    cap = ['mov eax, 9', 'mov qword ptr [rsp + 0x18], rax']
    if candidate:
        check(names[119] == 'mov r12d, 9' and names[129:131] == cap, 'object init')
        names[119:131] = cap+names[120:129]+['length 9']
        for i in (193, 297, 307):
            names[i], names[i+1] = names[i+1], names[i]
    else:
        check(names[119:121] == cap and names[130] == 'mov edi, 9', 'node init')
        names[130] = 'length 9'
    return names


def unwind(a, entry, parts, read, personality, target, candidate):
    cie, fde, table = parts
    c, f = linked_frame(cie, fde, entry, personality)
    t = read('.eh_frame', entry['fde'], 4+u32(read('.eh_frame', entry['fde'], 4), 0))
    check(c == read('.eh_frame', entry['cie'], len(c)), 'CIE')
    print('frames', c.hex(), f.hex(), t.hex())
    if a == DESC:
        check(f == t and not table and not entry['lsda'], 'helper CFI')
        return
    check(len(f) == 88 and len(t) == 84 and f[84:] == bytes(4)
          and [(i, x, t[i]) for i, x in enumerate(f[:84]) if x != t[i]]
          == [(0, 84, 80), (12, 32, 33), (56, 10, 11)], 'row CFI')
    original = read('.gcc_except_table', entry['lsda'], len(table))
    print('LSDA', table.hex(), original.hex())
    def sites(b, ins):
        check(len(b) == 88 and b[:5] == bytes.fromhex('ff9b51014a'), 'LSDA header')
        pc = {x.address-ROW: i for i, x in enumerate(ins)}
        pc[ins[-1].address+ins[-1].size-ROW] = len(ins)
        i = 5
        def leb():
            nonlocal i
            v = shift = 0
            while i < 79:
                x = b[i]
                i += 1
                v |= (x & 127) << shift
                if x < 128:
                    return v
                shift += 7
            raise ValueError('truncated ULEB')
        result = []
        while i < 79:
            start, n, pad, action = leb(), leb(), leb(), leb()
            result.append((pc[start], pc[start+n], pc[pad] if pad else None, action))
        return result
    actual, expected = sites(table, candidate), sites(original, target)
    check(actual == expected and table[79:] == original[79:], 'call sites')
    print('LSDA instruction ranges, landing pads and actions', actual)


def xrefs(elf, read, entries, rel):
    code = elf.get_section_by_name('.text')
    blob = code.data()
    callers = []
    i = blob.find(b'\xe8')
    while 0 <= i <= len(blob)-5:
        va = code['sh_addr']+i
        if va+5+struct.unpack_from('<i', blob, i+1)[0] == ROW:
            callers.append(va)
        i = blob.find(b'\xe8', i+1)
    check(callers == [0x58ea606, 0x58eeb50] and ROW not in rel.values(), 'direct callers')
    for start, site in zip([0x58e9e20, 0x58eeb20], callers, strict=True):
        ins = {v: (op, args) for v, _, op, args in
               CS.disasm_lite(read('.text', start, entries[start]['end']-start), start)}
        check(ins[site] == ('call', hex(ROW)), 'call')
        if start == 0x58eeb20:
            check(ins[0x58eeb3d] == ('cmp', 'rax, 2') and ins[0x58eeb41] == ('jne', '0x58eeb5a')
                  and ins[0x58eeb43] == ('add', 'r14, 8') and ins[0x58eeb4a] == ('mov', 'rdx, r14'), 'tag')
        else:
            check(ins[0x58ea5e1] == ('lea', 'rdx, [rsp + 0xe0]') and
                  ins[0x58ea5e9] == ('lea', 'rcx, [rsp + 0x340]'), 'stack')
        print('xref', hex(start), hex(site), hex(ROW))
    plt = elf.get_section_by_name('.rela.plt')
    syms = elf.get_section(plt['sh_link'])
    slot, = [r['r_offset'] for r in plt.iter_relocations() if r['r_info_type'] == 7
             and syms.get_symbol(r['r_info_sym']).name == '_Unwind_Resume']
    va = LINKS['resume'][2]
    check(read('.plt', va, 6) == b'\xff\x25'+struct.pack('<i', slot-va-6), 'resume')


def main():
    data = (ROOT/NODE).read_bytes()
    check(sha(data) == SHA, NODE)
    print(HERE.name, SHA, sys.version.split()[0], capstone.__version__)
    print(subprocess.check_output(['rustc', '+1.95.0', '-vV'], text=True).strip())
    elf = ELFFile(io.BytesIO(data))
    def read(name, va, n):
        s = elf.get_section_by_name(name)
        i = va-s['sh_addr']
        check(0 <= i <= s['sh_size']-n, name)
        pos = s['sh_offset']+i
        return data[pos:pos+n]
    entries = {e['start']: e for e in fde_extents.eh_frame_records(data)[1]}
    rel = {r['r_offset']: r['r_addend'] for r in elf.get_section_by_name('.rela.dyn').iter_relocations()
           if r['r_info_type'] == 8}
    personality, = [va for va, dest in rel.items() if dest == 0x5cad7b0]
    xrefs(elf, read, entries, rel)
    first = build(read, rel, entries)
    check(first == build(read, rel, entries), 'two builds')
    for a in (DESC, ROW):
        raw, rows, parts = first[a]
        placed = place(a, raw, rows)
        target = read('.text', a, SPECS[a][1])
        print('two builds', entries[a], 'RELA', len(rows), 'lengths', len(raw), len(target))
        print('raw', raw.hex())
        print('placed', placed.hex())
        print('target sha256', sha(target))
        print('RELA', json.dumps([dict(r, symbol=slab.stable(r['symbol'])) for r in rows], sort_keys=True))
        ref = ins = None
        if a == DESC:
            check(placed == target, 'price text')
            print('helper raw', sum(x == y for x, y in zip(raw, target, strict=True)), 'placed 299/299')
        else:
            ref, ins = decode(target), decode(placed)
            expected = compare_flow(ref, False)
            actual = compare_flow(ins, True)
            mismatches = [(i, x, y) for i, (x, y) in enumerate(zip(expected, actual, strict=True)) if x != y]
            check(not mismatches, mismatches[:10])
            print('extent mismatch. ordered operations', len(expected), 'calls',
                  sum(x.mnemonic == 'call' for x in ref), 'differences after scheduling', mismatches)
        unwind(a, entries[a], parts, read, personality, ref, ins)

        def reject(b, altered):
            try:
                z = place(a, b, altered)
                passes = z == target if a == DESC else compare_flow(decode(z), True) == expected
            except (ValueError, KeyError):
                return
            check(not passes, 'accepted corruption')
        for i, r in enumerate(rows):
            for delta in [dict(dest=r['dest']+8), dict(kind=0), dict(addend=0)]:
                reject(raw, rows[:i]+[dict(r, **delta)]+rows[i+1:])
        reject(raw[:-1], rows)
        reject(raw, rows[:-1])
        if a == DESC:
            changes = range(len(raw))
        else:
            # Tag, child slice, output fields, allocation, cleanup and internal branches.
            changes = [x.address-ROW+x.size-1 for x in ins if x.mnemonic.startswith('j')]
            changes += [x.address-ROW+x.size-1 for x in ins
                        if x.mnemonic.startswith('mov') and ('[r14' in x.op_str or '[rbx' in x.op_str)]
            changes += [ins[i].address-ROW+ins[i].size-1 for i in (119, 129, 286, 297, 307)]
        for i in changes:
            bad = bytearray(raw)
            bad[i] ^= 1
            reject(bad, rows)
        print('rejected', len(changes)+3*len(rows)+2, 'controls')


if __name__ == '__main__':
    main()
