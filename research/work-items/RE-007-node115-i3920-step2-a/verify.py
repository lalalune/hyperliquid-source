"""Trace Main's fourth field from the compiled calls, retaining raw and placed comparisons."""
from collections import defaultdict
from io import BytesIO
import json
import re
import struct
import sys
from argparse import ArgumentParser

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile
from build import BASE, HERE, NODE, ROOT, check, digest, path

# Linked VAs. The insert and dying_next edges exchange inlining decisions.
# Offsets here point at relocation fields, one past E8 on a direct call.
LOW = dict(enum=0x17b9270, main=0x1a568d0, reader=0x1ab1a90, seq=0x1849960, scalar=0x24060a0,
           table=0x642eb58, fmt=0x2420840, display=0x2d49fb0, error=0x18be120,
           insert=0x26dbd40, dying=0x2444c50, drop=0x2476150, seq_field=0x59b, scalar_field=0xa4,
           insert_fields=(0x2fb, 0x7d), dying_field=0x1f7, drop_field=0x222, bin8=0x3da)
HIGH = dict(enum=0x4790bd0, main=0x4956f90, reader=0x49ce8a0, seq=0x4820aa0, scalar=0x5380020,
            table=0x64a5f60, fmt=0x53d59d0, display=0x57a6f70, error=0x4892290,
            insert=0x51d4920, dying=0x51e1590, drop=0x5242320, seq_field=0x574, scalar_field=0x57,
            insert_fields=(0x25a, 0x73), dying_field=0x127, drop_field=0x15a, bin8=0x374)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def _strict_object_pairs_218_2334(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def signed(raw, off):
    return struct.unpack_from('<i', raw, off)[0]


def one(items):
    result, = items
    return result


def instructions(data, a):
    code = list(md.disasm(data, a))
    check(sum(i.size for i in code) == len(data), ('disassembly extent', hex(a)))
    return {i.address-a: i for i in code}


class Node:
    def __init__(self):
        data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        check(digest(data) == NODE, 'node digest')
        elf = ELFFile(BytesIO(data))
        self.sections = {s.name: (s['sh_addr'], s.data()) for s in elf.iter_sections()
                         if s.name in {'.text', '.rodata', '.data.rel.ro', '.eh_frame', '.eh_frame_hdr'}}
        self.relative = {}
        slots = {LOW['table']+24, HIGH['table']+24, 0x64dfeb0, 0x64e3cb8, 0x64dfed0}
        for loc, info, add in struct.iter_unpack('<QQq', elf.get_section_by_name('.rela.dyn').data()):
            if loc in slots:
                check(info == 8 and loc not in self.relative, 'unique RELATIVE')
                self.relative[loc] = add
        check(self.relative.keys() == slots, 'missing RELATIVE')
        base, hdr = self.sections['.eh_frame_hdr']
        check(hdr[:4] == bytes.fromhex('011b033b'), 'frame pointer encodings')
        n = struct.unpack_from('<I', hdr, 8)[0]
        self.index = {base+pc: base+fde for pc, fde in struct.iter_unpack('<ii', hdr[12:12+n*8])}
        check(len(self.index) == n, 'header count')

    def read(self, sec, va, size):
        base, data = self.sections[sec]
        check(0 <= va-base <= len(data)-size, (sec, hex(va), size))
        return data[va-base:va-base+size]

    def frame(self, a):
        f = self.index[a]
        size, cie, rel, n, aug = struct.unpack('<IIiIB', self.read('.eh_frame', f, 17))
        check(f+8+rel == a and n > 0 and aug in (0, 4), 'FDE body')
        data = self.read('.eh_frame', f, size+4)
        return dict(start=a, end=a+n, fde=f, cie=f+4-cie, lsda=f+17+signed(data,17) if aug else None,
                    fde_hex=data.hex())

    def body(self, a):
        return self.read('.text', a, self.frame(a)['end']-a)


def stable_refs(name):
    """Rebase Rust v0 display backreferences for an 11-digit crate hash."""
    if '_R' not in name:
        return name
    prefix, _, body = name.partition('_R')
    digits = '0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ'
    shifts = []

    def move(token):
        value = token[0]
        if value.startswith('Cs'):
            shifts.append((token.end(), 11 - len(token[1])))
            return value
        # Backrefs encode index minus one in base 62. B_ always refers to 0.
        index = 0
        for char in token[2]:
            index = 62*index + digits.index(char)
        index += 1
        if index >= token.start():
            return value
        adjusted = index + sum(delta for end, delta in shifts if end <= index)
        if adjusted == index:
            return value
        encoded = ''
        number = adjusted - 1
        while number:
            number, remainder = divmod(number, 62)
            encoded = digits[remainder] + encoded
        new = 'B' + (encoded or '0') + '_'
        shifts.append((token.end(), len(new)-len(value)))
        return new

    # Three digits cover every possible reference in this packet. The
    # bound also prevents identifiers such as Box from consuming a hash.
    check(len(body) < 62**3, 'v0 display name too long')
    return prefix + '_R' + re.sub(r'Cs([A-Za-z0-9]{1,11})_|B([A-Za-z0-9]{1,3})_', move, body)


def canon(s):
    # Canonicalize descriptions only. Symbol lookup always uses exact names.
    s = stable_refs(s)
    s = re.sub(r'\.llvm\.\d+', '.llvm.N', s)
    s = re.sub(r'anon\.[0-9a-f]{32}', 'anon.H', s)
    return re.sub(r'Cs[A-Za-z0-9]+_', 'Cs_', s)


class Objects:
    def __init__(self, folder):
        self.defs = defaultdict(list)
        for p in sorted(folder.glob('*.o')):
            obj = ELFFile(BytesIO(p.read_bytes()))
            for s in obj.get_section_by_name('.symtab').iter_symbols():
                if isinstance(s['st_shndx'], int) and s.name and s['st_size']:
                    self.defs[s.name].append((obj, s))

    def find(self, *parts):
        return self.function(one(k for k in self.defs if all(t in k for t in parts)))

    def function(self, key, obj=None):
        choices = self.defs[key]
        e, s = one((e, s) for e, s in choices if obj is None or obj is e)
        sec = e.get_section(s['st_shndx'])
        check(s['st_info']['type'] == 'STT_FUNC' and s['st_value'] == 0 and
              sec['sh_flags'] & 4 and sec.data_size == s['st_size'], ('STT_FUNC extent', key))
        return Unit(self, e, sec, key)


class Unit:
    def __init__(self, objs, e, sec, name):
        self.objs, self.e, self.sec, self.name = objs, e, sec, name
        self.raw = sec.data()
        self.fields = {}
        rels = e.get_section_by_name('.rela'+sec.name)
        if rels is None:
            return
        sy = e.get_section(rels['sh_link'])
        for r in rels.iter_relocations():
            off = r['r_offset']
            t = sy.get_symbol(r['r_info_sym'])
            key = t.name or e.get_section(t['st_shndx']).name
            check(off not in self.fields, 'duplicate RELA')
            self.fields[off] = (r['r_info_type'], r['r_addend'], key, t)

    def callee(self, off):
        kind, add, name, t = self.fields[off]
        check((kind, add) == (4, -4) and self.raw[off-1] == 0xe8, ('direct rel32', off))
        local = self.e if isinstance(t['st_shndx'], int) else None
        return self.objs.function(name.removeprefix('.text.'), local)

    def data(self, off):
        kind, add, key, t = self.fields[off]
        check(kind == 2 and add == -4, 'PC32 data')
        e = self.e
        if not isinstance(t['st_shndx'], int):
            e, t = one(self.objs.defs[key])
        data = Unit(self.objs, e, e.get_section(t['st_shndx']), key)
        offset, size = t['st_value'], t['st_size']
        if offset or (size and size != len(data.raw)):
            check(not data.fields and 0 < size <= len(data.raw)-offset, 'pooled literal')
            data.raw = data.raw[offset:offset+size]
        return data


def apply(raw, a, fields):
    out = bytearray(raw)
    for off, kind, add, addr, _ in fields:
        check(kind in (2, 4, 9) and out[off:off+4] == bytes(4), 'invalid or overlapping RELA')
        struct.pack_into('<i', out, off, addr+add-(a+off))
    return bytes(out)


def compare(unit, a, role, node, prior):
    target = node.body(a)
    src = unit.raw
    row = dict(role=role, symbol=canon(unit.name), frame=node.frame(a), raw_hex=src.hex(),
               source_sha256=digest(src), target_sha256=digest(target), source_length=len(src),
               target_length=len(target))
    if len(src) != len(target):
        return row | dict(status='extent-mismatch')
    # Never interpret target operands under an incompatible source layout.
    mask = {off+i for off in unit.fields for i in range(4)}
    diff = [i for i, (b, c) in enumerate(zip(src, target)) if b != c]
    fixed = sorted(set(diff)-mask)
    if fixed:
        relas = [[off, k, add, canon(key)] for off, (k,add,key,_) in sorted(unit.fields.items())]
        return row | dict(status='different', source_rela=relas, raw_differences=diff, nonfield_differences=fixed)
    code = instructions(target, a)
    operands = {}
    for off, ins in code.items():
        if ins.imm_size == 4:
            operands[off+ins.imm_offset] = ins
        if 'rip' in ins.op_str and ins.disp_offset:
            operands[off+ins.disp_offset] = ins
    saved = {r[0]: r[3] for r in prior[hex(a)]['rela']} if prior else None
    fields = []
    for off, (kind, add, key, _) in sorted(unit.fields.items()):
        ins = operands[off]
        if kind == 4:
            check(ins.mnemonic in ('call', 'jmp') and ins.imm_size == 4, 'branch RELA')
        else:
            check('rip' in ins.op_str and ins.disp == signed(target, off) and ins.disp_offset + 4 <= ins.size, 'RIP RELA')
        # Only the first evidence export observes placements. Normal replay
        # reads frozen symbol/GOT/PLT bases from the packet.
        base = saved[off] if saved is not None else a+off+signed(target, off)-add
        fields.append([off, kind, add, base, canon(key)])
    check(len(mask) == len(fields)*4, 'overlap')
    placed = apply(src, a, fields)
    row.update(rela=fields, raw_differences=diff, nonfield_differences=fixed,
               placed_sha256=digest(placed), placed_hex=placed.hex(),
               status='placed' if diff else 'raw')
    # Keep the operand slots zero before placement, including on source controls.
    def matches(source, binary):
        return len(source) == len(binary) and apply(source, a, fields) == binary

    check(matches(src, target), 'whole body')
    mutated = bytearray(target)
    for i in range(len(target)):
        mutated[i] ^= 1
        check(placed != mutated, 'target byte control')
        mutated[i] ^= 1
    for j in range(len(fields)):
        wrong = [f.copy() for f in fields]
        wrong[j][3] += 1
        check(apply(src, a, wrong) != target, 'changed binding')
        check(apply(src, a, fields[:j]+fields[j+1:]) != target, 'missing RELA')
    check(not matches(src[:-1], target) and not matches(src, target + bytes(1)), 'extent controls')
    for i in (0, len(src)-1):
        source = bytearray(src)
        source[i] ^= 1
        try:
            accepted = matches(source, target)
        except ValueError as e:
            check(i in mask and 'RELA' in str(e), 'unexpected operand error')
            accepted = False
        check(not accepted, 'source boundary byte')
    return row


def dest(row, off):
    return one(base for pos, _, _, base, _ in row['rela'] if pos == off)


def switches(unit, row, node, off, index, rel):
    a = row['frame']['start']
    base = dest(row, off)
    table = unit.data(off)
    size = len(table.raw)
    check(size == (1936 if index == 3 else 972) and table.raw == bytes(size), 'switch extent')
    check(sorted(table.fields) == list(range(0, size, 4)), 'complete switch')
    placed = bytearray(size)
    ins = instructions(unit.raw, a)
    origins = sorted({add+4 for _, kind, add, addr, _ in row['rela'] if kind == 2 and addr == base})
    selected = []
    for pos, (kind, add, _, t) in sorted(table.fields.items()):
        check(kind == 2 and t['st_shndx'] == unit.e.get_section_index(unit.sec.name), 'switch text symbol')
        start = max(x for x in origins if x <= pos)
        offset = add+start-pos
        check(offset in ins, 'switch instruction boundary')
        if pos == (1916 if index == 3 else 0) + 4*index:
            check(offset == rel, 'switch route')
        selected.append(offset)
        struct.pack_into('<i', placed, pos, a+add-(base+pos))
    check(node.read('.rodata', base, size) == placed, 'switch bytes')
    return dict(base=base, starts=origins, instruction_offsets=selected, placed_sha256=digest(placed))


def check_route(node, x, objs, rows, prior):
    main = objs.find('MainOrHip3', '9any_inner', '10visit_enum9___Visitor')
    reader = main.callee(0x884)
    check(main.callee(0x1cf0).name == reader.name and all(
        tag in reader.name for tag in ('BTreeSet', '4Perp', '9any_inner', 'SeqVisitor')), 'set instance')
    seq = reader.callee(x['seq_field'])
    check(all(tag in seq.name for tag in ('4Perp', 'SeqDeserializer', 'Copied', 'visit_seq')), 'copied bytes')
    scalar = seq.callee(x['scalar_field'])
    check('4Perp' in scalar.name and 'U8Deserializer' in scalar.name, 'newtype element')
    table = scalar.data(0x23)
    check(table.fields.keys() == {24}, 'Expected vtable')
    kind, add, method, t = table.fields[24]
    check((kind, add) == (1, 0) and '4Perp' in method and '8Expected3fmt' in method, 'method symbol')
    fmt = objs.function(method, table.e if isinstance(t['st_shndx'], int) else None)
    check(table.raw == struct.pack('<QQQQ', 0, 0, 1, 0) == node.read('.data.rel.ro', x['table'], 32),
          'unrelocated Expected table')
    check(node.relative[x['table']+24] == x['fmt'], 'method dynamic relocation')
    f1, f2 = x['insert_fields']
    insertion = reader.callee(f1)
    check(insertion.name == seq.callee(f2).name and '4Perp' in insertion.name, 'same set insertion')
    drop = seq.callee(x['drop_field'])
    check('4Perp' in drop.name and '4drop' in drop.name, 'set drop')
    dying = seq.callee(x['dying_field'])
    check('dying_next' in dying.name, 'cleanup')
    display = objs.function(scalar.fields[0x4f][2])
    error = scalar.callee(0x65)
    enum = objs.find('MainOrHip3', 'deserialize_enum')
    check(any(k == main.name for _, _, k, _ in enum.fields.values()), 'compiled dispatch to Main')
    units = dict(enum=enum, main=main, reader=reader, seq=seq, scalar=scalar, fmt=fmt, display=display,
                 error=error, insert=insertion, drop=drop, dying=dying)
    local = {}
    for role, unit in units.items():
        a = x[role]
        row = compare(unit, a, role, node, prior)
        expected = 'raw' if role == 'display' else 'placed'
        if (role == 'enum' and x is LOW) or (role == 'insert' and x is HIGH):
            expected = 'extent-mismatch'
        elif role == 'dying':
            expected = 'extent-mismatch' if x is LOW else 'different'
        check(row['status'] == expected, (role, row['status'], len(unit.raw), expected))
        rows[hex(a)] = local[role] = row

    code = instructions(node.body(x['enum']), x['enum'])
    check(code[0x14f].mnemonic == 'call' and code[0x14f].operands[0].imm == x['main'], 'dispatch')
    links = [
        ('main', 0x884, 'reader'), ('main', 0x1cf0, 'reader'), ('reader', x['seq_field'], 'seq'),
        ('seq', x['scalar_field'], 'scalar'), ('reader', f1, 'insert'), ('seq', f2, 'insert'),
        ('seq', x['dying_field'], 'dying'), ('seq', x['drop_field'], 'drop'),
        ('scalar', 0x4f, 'display'), ('scalar', 0x65, 'error'), ('scalar', 0x23, 'table')]
    if x is HIGH:
        links.append(('enum', 0x150, 'main'))
    for role, off, key in links:
        check(dest(local[role], off) == x[key], ('linked edge', role, key))
    check(dest(local['scalar'], 0x39) == 0x64dfed0 and node.relative[0x64dfed0] == 0x5c4f380, 'Unexpected fmt')
    check(dest(local['reader'], 0xa8) == 0x64e3cb8 and node.relative[0x64e3cb8] == 0x3438730, 'any_num')
    p = 0x1b4 if x is LOW else 0x1b3
    check(dest(local['reader'], p) == 0x64dfeb0 and node.relative[0x64dfeb0] == 0x14b7aa0, 'normal element')
    for role, off, literal in [('main', 0x174d, b'assets_at_open_interest_cap'),
                               ('main', 0x216d, b'assets_at_open_interest_cap'),
                               ('scalar', 0x5b, b'\x0einvalid type: \xc0\x0b, expected \xc0\0'),
                               ('fmt', 0xe, b'tuple struct Perp')]:
        addr = dest(local[role], off)
        check(node.read('.rodata', addr, len(literal)) == units[role].data(off).raw == literal, 'literal')
    check(dest(local['fmt'], 0xe) == 0x7a02c8, 'Perp literal')
    main_switch = switches(main, local['main'], node, 0xa1, 3, 0x85b)
    read_switch = switches(reader, local['reader'], node, 0x89, 0xc4, x['bin8'])

    # Redirect the two valid identities across regions. All opcode bytes
    # survive. Check the bound RELATIVE addend and the complete placed text.
    other = HIGH if x is LOW else LOW
    for off in (0x884, 0x1cf0):
        wrong = [r.copy() for r in local['main']['rela']]
        one(r for r in wrong if r[0] == off)[3] = other['reader']
        check(apply(main.raw, x['main'], wrong) != node.body(x['main']), 'redirected set')
    check(node.relative[other['table']+24] != x['fmt'], 'wrong vtable method')
    # Two independent legacy Oid probes had identical *unlinked* sequence
    # bodies. Their type name cannot be inferred from those instructions.
    if x is LOW:
        packet, offset, alternate = 'RE-001-node115-residual-book-set', 0, 0x24202e0
    else:
        packet, offset, alternate = 'RE-010-i3919-exchange-state-readers', 83700, 0x5942210
    with (HERE.parent / packet / 'bodies.bin').open('rb') as f:
        f.seek(offset)
        check(f.read(len(seq.raw)) == seq.raw, 'Oid sequence control')
    other_body = node.body(alternate)
    check(len(other_body) == 25 and alternate+18+signed(other_body, 14) == 0x456840 and
          node.read('.rodata', 0x456840, 16) == b'tuple struct Oid', 'negative formatter')
    diff = [i for i in range(25) if i not in range(14,18) and other_body[i] != fmt.raw[i]]
    check(diff == [19] and other_body[19] == 16 and fmt.raw[19] == 17, 'formatter discrimination')
    check(node.relative[x['table']+24] != alternate, 'Oid vtable substitution')
    return dict(oid_control=dict(packet=packet, offset=offset, method=alternate,
                                 method_sha256=digest(other_body), differing_fixed_offsets=diff),
                main_switch=main_switch, set_switch=read_switch, edges=[list(link) for link in links],
                enum_call=bytes(code[0x14f].bytes).hex(), table=x['table'], table_hex=table.raw.hex(),
                absolute=[24, kind, add, canon(method)], relative=[x['table']+24, 8, x['fmt']])


def probe(folder, node, prior=None):
    rows = {}
    report = dict(issue=3920, base=BASE, artifact_sha256=NODE, rows=rows)
    for group, x in [('lower', LOW), ('upper', HIGH)]:
        obs = Objects(folder / group)
        report[group] = check_route(node, x, obs, rows, prior)
        log = (folder / group / 'cases.log').read_text()
        check(log == (folder / 'lower/cases.log').read_text(), 'behavior outputs')
        report['behavior'] = log
    base = Objects(folder / 'plain')
    main = base.find('MainOrHip3', '9any_inner', '10visit_enum9___Visitor')
    reader = main.callee(0x884)
    seq = reader.callee(0x59b)
    check('SeqVisitorj' in reader.name and reader.name == main.callee(0x1cf0).name, 'usize instance')
    check(main.raw.hex() == rows[hex(LOW['main'])]['raw_hex'] and
          reader.raw.hex() == rows[hex(LOW['reader'])]['raw_hex'], 'masked ambiguity')
    check(len(seq.raw) == 425 and '4Perp' not in seq.name, 'plain copied sequence')
    report['usize'] = dict(main_symbol=canon(main.name), reader_symbol=canon(reader.name),
                           reader_hash=digest(reader.raw), main_hash=digest(main.raw),
                           sequence=compare(seq, LOW['seq'], 'plain', node, None))
    check(report['usize']['sequence']['status'] == 'extent-mismatch', 'control extent')
    # Preserve the failed lead as a diagnostic, outside the Main path totals.
    hip = base.find('MainOrHip3', '9any_inner', '10visit_enums_9___Visitor')
    report['other_variant'] = [compare(hip, a, 'hip3', node, None) for a in (0x1c31270, 0x4ae7bd0)]
    check([len(row['nonfield_differences']) for row in report['other_variant']] == [1893,1892], 'old mismatch')
    return report


def summarize(report):
    total = raw = fields = success = equal = 0
    print('VA role source target raw_equal fields status')
    for addr, row in report['rows'].items():
        n = row['source_length']
        status = row['status']
        matched = n-len(row['raw_differences']) if 'raw_differences' in row else '-'
        count = len(row['rela']) if 'rela' in row else '-'
        print(addr, row['role'], n, row['target_length'], matched, count, status,
              len(row['nonfield_differences']) if status == 'different' else '')
        if status in ('raw', 'placed'):
            total += n
            raw += matched
            fields += count
            success += 1
            equal += int(status == 'raw')
    print('Main path targets', len(report['rows']), 'raw', equal, 'placed only', success-equal,
          'unmatched', len(report['rows'])-success)
    print('Qualifying subset', success, 'raw bytes', raw, '/', total, 'outside fields', total-4*fields,
          'placed', total, 'RELAs', fields)
    print('Controls per build', total, 'target byte flips,', fields, 'binding shifts,', fields,
          'omitted RELAs,', 2*success, 'extent checks,', 2*success, 'source boundary flips, 4 cross-calls, 2 wrong table slots, 2 Oid methods')
    print('Plain usize: same caller and lower set bytes, copied-byte visitor 425 vs 564')
    print('Excluded Hip3: 1893 and 1892 differences outside fields')
    print(report['behavior'], end='')


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument('first')
    parser.add_argument('second')
    parser.add_argument('--emit', action='store_true', help='print regenerated JSON instead of checking records')
    args = parser.parse_args()
    node = Node()
    left, right = path(args.first), path(args.second)
    check(left.resolve() != right.resolve(), 'two different builds required')
    saved = None if args.emit else json.loads((HERE / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_218_2334)
    a = probe(left, node, saved['rows'] if saved else None)
    b = probe(right, node, a['rows'])
    check(a == b, 'clean builds differ')
    if args.emit:
        print(json.dumps(a, separators=(',', ':')))
        return
    check(a == saved, 'replay drift')
    print(HERE.name, 'issue #3920', BASE, NODE)
    print('Python', sys.version.split()[0], 'Capstone', cs.__version__, 'pyelftools', elftools.__version__)
    print('Two post-ThinLTO comparisons and case logs agree with records.json')
    summarize(a)


if __name__ == '__main__':
    main()
