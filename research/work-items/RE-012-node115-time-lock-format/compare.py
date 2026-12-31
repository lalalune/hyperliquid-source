"""RE-012 #3927. Resolve a time-lock formatting twin using its call site and data."""
import argparse
import json
import struct
import sys
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_MEM, X86_REG_RIP, X86_OP_IMM

ROOT = Path('research/work-items')
sys.path.insert(0, str(ROOT / 'RE-012-node115-startup-end-height-rebuild/joint'))
import check as c
from check import require, symbol, digest

PARENT, STRING, ERROR, SHORT, DROP = 0x5961a30, 0x58621b0, 0x5616340, 0x582a220, 0x594f460
FREE, PAD = 0x64df4a0, 0x64df720
FIELDS = {
    STRING: [(PAD, 'Formatter3pad')],
    ERROR: [(0x92b490, '.rodata.'), (0x64ab940, '.data.rel.ro.'), (PAD, 'Formatter3pad')],
    SHORT: [(0x64e0120, 'ArgumentsNtB5_7Display'), (0x64b0ec0, '.data.rel.ro.'),
            (0x43b857, '.Lanon'), (0x64df6f0, 'fmt5write'), (0x9365e2, '.rodata.')],
    DROP: [(FREE, '_rjem_sdallocx')]*2,
}
GOT = {PAD: 0x167fa70, FREE: 0x635de30, 0x64e0120: 0x1688720, 0x64df6f0: 0x1680500,
       0x64e0b18: 0x150b310}
# Native addresses in the order of instruction decoding. One extra deallocation reference.
EDGES = [0x64e0938, 0x64dfca8, 0x64df9f8, FREE, STRING, ERROR, 0x449f96, SHORT,
         0x43b857, 0x64b6800, 0x64e0b18, FREE, FREE, FREE, FREE, DROP, 0x63f0a50]
ROLES = ['Components', 'from_utf8', 'bcmp', '_rjem_sdallocx', 'String', 'ParseIntError',
         '.Lanon', '5Short', '.Lanon', '.data.rel.ro.', 'warn', '_rjem_sdallocx',
         '_rjem_sdallocx', '_rjem_sdallocx', 'drop_in_place', '_Unwind_Resume']


def decode(raw, start, kinds=None):
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    refs = {}
    n = end = 0
    for ins in md.disasm(raw, start):
        n += 1
        end = ins.address + ins.size
        for op in ins.operands:
            if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                require(ins.disp_size == 4, 'RIP width')
                if kinds is not None:
                    kinds.append(ins.mnemonic)
                refs[ins.address-start+ins.disp_offset] = end + op.mem.disp
            elif op.type == X86_OP_IMM and ins.mnemonic == 'call':
                require(ins.imm_size == 4, 'rel32 width')
                if kinds is not None:
                    kinds.append(ins.mnemonic)
                refs[ins.address-start+ins.imm_offset] = op.imm
    require(end == start + len(raw), 'incomplete decode')
    return n, refs


def literal(e, s):
    section = e.get_section(s['st_shndx']).data()
    at, size = s['st_value'], s['st_size']
    return section[at:at+size] if size else section[at:]


def strings(m, o, e, s, folder):
    base = 0x64ab940
    slots = {8*i: m.relative[0x6408150+8*i] for i in range(5)}
    c.check_table(m, base, literal(e, s), slots)
    core, = folder.glob('hl.core-*.o')
    elf = c.ELFFile(c.BytesIO(core.read_bytes()))
    links = o.links(e, s['st_shndx'])
    require(set(links) == set(slots), 'five messages')
    out = []
    for off, addr in slots.items():
        kind, add, t = links[off]
        require((kind, add, t['st_shndx']) == (1, 0, 'SHN_UNDEF'), 'message link')
        ref, = elf.get_section_by_name('.symtab').get_symbol_by_name(t.name)
        size = int.from_bytes(m.read(0x92b490+off, 8), 'little')
        raw = literal(elf, ref)
        require(ref['st_info']['type'] == 'STT_OBJECT' and ref['st_size'] == len(raw) == size
                and raw == m.read(addr, size), 'message bytes')
        out.append((off, addr, t.name, raw.decode('ascii')))
        c.exits.reject(lambda: c.check_table(m, base, literal(e, s), {**slots, off: addr+1}))
    return out


def writer(m, o, e, s):
    slots = {24: 0x14cd3b0, 32: 0x57d66c0, 40: 0x57d6880}
    raw = literal(e, s)
    require(len(raw) == 48, 'writer length')
    c.check_table(m, 0x64b0ec0, raw, slots)
    refs = o.links(e, s['st_shndx'])
    require(set(refs) == set(slots), 'writer links')
    result = []
    for off, role in zip(slots, ('write_str', 'write_char', 'write_fmt'), strict=True):
        kind, add, t = refs[off]
        name = symbol(e, t)
        require((kind, add) == (1, 0) and 'Limited' in name and role in name, 'writer role')
        result.append((off, slots[off], name))
    return result


def previous(code, native):
    p = ROOT / 'RE-002-node115-harness-rematch-01'
    record = json.loads((p/'census.json').read_bytes())['records'][593]
    pos = record['source_offset']
    require(record['start'] == ERROR and record['end'] == ERROR + 43
            and 'Debug' in record['symbol'] and record['component'] == 'foundation'
            and (p/'bodies.bin').read_bytes()[pos:pos+43] == code
            and record['source_body_sha256'] == digest(code)
            and record['target_body_sha256'] == digest(native), 'twin')
    refs = record['references']
    require(refs[0][0] == '!' and 'write_str' in refs[2][1], 'prior negative')
    return dict(id=record['id'], symbol=record['symbol'], references=refs)


def helper(m, o, eh, frames, va, name, folder):
    e, i, code = o.text(name)
    native = m.read(va, frames[va]['end']-va)
    _, detected = decode(native, va)
    rows, fields, data = [], [], {}
    for (off, (kind, add, t)), (to, role) in zip(sorted(o.links(e, i).items()), FIELDS[va], strict=True):
        label = symbol(e, t)
        require(role in label and (kind, add) == (9 if to in GOT else 2, -4), 'helper role')
        fields.append((off, to))
        rows.append((off, kind, add, label, to))
        if to in GOT:
            data[hex(to)] = m.relative[to]
        elif to == 0x64ab940:
            data[hex(to)] = strings(m, o, e, t, folder)
        elif to == 0x64b0ec0:
            data[hex(to)] = writer(m, o, e, t)
        else:
            raw = literal(e, t)
            require(len(raw) == {0x92b490: 40, 0x43b857: 2, 0x9365e2: 5}[to]
                    and m.read(to, len(raw)) == raw, 'data bytes')
            data[hex(to)] = raw.hex()
    require(detected == dict(fields), 'native xrefs')
    c.place(code, va, fields, native)
    for j in range(len(code)):
        bad = bytearray(code)
        bad[j] ^= 1
        c.exits.reject(lambda: c.place(bad, va, fields, native))
    for off, to in fields:
        bad = [(x, y+int(x == off)) for x, y in fields]
        c.exits.reject(lambda: c.place(code, va, bad, native))
    for bad in (code[:-1], code+b'\0'):
        c.exits.reject(lambda: c.place(bad, va, fields, native))
    return dict(symbol=name, source=code.hex(), native=native.hex(), fields=rows, data=data,
                prior=previous(code, native) if va == ERROR else None,
                unwind=c.metadata(o, e, i, code, m, eh, frames, va))


def evaluate(folder, m, eh, frames, inspect=False):
    o = c.Objects(folder)
    name = o.find('spec_from_iter', 'visor_time_lock')
    e, i, code = o.text(name)
    native = m.read(PARENT, frames[PARENT]['end']-PARENT)
    target_ops, source_ops = [], []
    n, refs = decode(native, PARENT, target_ops)
    count, src = decode(code, 0, source_ops)
    require(target_ops == ['call']*4 + ['lea']*6 + ['call']*3 + ['mov'] + ['call']*3,
            'target reference classes')
    if inspect:
        require(source_ops == target_ops, 'inspect_err reference classes')
    links = o.links(e, i)
    require(set(src) == set(links) and list(refs.values()) == EDGES and refs[0x270] == ERROR,
            'collector fields')
    require((len(native), n) == (1026, 244) and
            (len(code), count) == ((1043, 249) if inspect else (1005, 246)), 'collector ranges')
    rows, children = [], {}
    # Collapse only the repeated sdallocx role. No per-call pairing within that run.
    edges = EDGES if inspect else EDGES[:14]+EDGES[15:]
    roles = ROLES[:14]+['_rjem_sdallocx']+ROLES[14:] if inspect else ROLES
    for (at, (kind, add, s)), va, role in zip(sorted(links.items()), edges, roles, strict=True):
        label = symbol(e, s)
        expected = 4 if va in (DROP, 0x63f0a50) else 9 if va >= 0x64df000 else 2
        require(role in label and (kind, add) == (expected, -4)
                and code[at:at+4] == bytes(4), 'collector role')
        rows.append((at, kind, add, label))
        if va in FIELDS:
            if len(o.functions[label]) > 1:
                require(isinstance(s['st_shndx'], int), 'ambiguous definition')
                o.functions[label] = [(f, t) for f, t in o.functions[label]
                                      if f == e and t['st_shndx'] == s['st_shndx']]
            require(('Display3fmt' in label if va != DROP else 'FilterMap' in label
                     and 'visor_time_lock' in label), 'child type')
            children[hex(va)] = helper(m, o, eh, frames, va, label, folder)
        elif va in (0x449f96, 0x43b857):
            size = 25 if va == 0x449f96 else 2
            require(literal(e, s) == m.read(va, size), 'format bytes')
        elif va == 0x64b6800:
            location = literal(e, s)
            require(len(location) == 24 and location != m.read(va, 24), 'caller mismatch')
    require(m.relative[0x64b6800] == 0x43bec9 and m.read(0x43bec9, 27) == b'node/src/visor_time_lock.rs'
            and struct.unpack('<QII', m.read(0x64b6808, 16)) == (27, 233, 36), 'caller')
    return dict(symbol=name, source=code.hex(), native=native.hex(), frame=frames[PARENT],
                source_count=count, native_count=n, source_refs=rows, native_refs=refs,
                format=m.read(0x449f96, 25).hex(), location=location.hex(), children=children)


def main():
    p = argparse.ArgumentParser()
    p.add_argument('a', type=Path)
    p.add_argument('b', type=Path)
    p.add_argument('inspect_a', type=Path)
    p.add_argument('inspect_b', type=Path)
    p.add_argument('--write', action='store_true')
    args = p.parse_args()
    require(args.a.resolve() != args.b.resolve(), 'independent builds')
    m = c.exits.arg.count.rep.readers.Image()
    sha = digest(m.data)
    require(sha == c.exits.v.LINK.BASE.TARGET_SHA and all(m.relative[a] == v for a, v in GOT.items()),
            'image or GOT')
    eh = c.ELFFile(c.BytesIO(m.data)).get_section_by_name('.eh_frame')
    _, records = c.exits.arg.count.output.pool.counter.eh_frame_records(m.data)
    frames = {r['start']: r for r in records}
    for va in [PARENT, *FIELDS]:
        overlap = [r for r in records if r['start'] < m.fdes[va] and va < r['end']]
        require(overlap == [frames[va]] and frames[va]['end'] == m.fdes[va], 'unique FDE')
    a, b = [evaluate(d, m, eh, frames) for d in (args.a, args.b)]
    require(args.inspect_a.resolve() != args.inspect_b.resolve(), 'independent alternatives')
    x, y = [evaluate(d, m, eh, frames, True) for d in (args.inspect_a, args.inspect_b)]
    require(a == b and x == y, 'unequal builds')
    for va, row in a['children'].items():
        require(row['source'] == x['children'][va]['source'], 'changed helper')
    print('RE-012 #3927 #115', sha)
    print(hex(PARENT), 'object 1005 vs target 1026, references 16 vs 17, no equality')
    print('inspect_err 1043 vs target 1026, all 17 reference classes in order, no equality')
    print('helper size outside_RELA placed fields')
    for va, row in a['children'].items():
        size = len(row['source'])//2
        count = len(row['fields'])
        print(va, size, size-4*count, size, count)
    print('0x5616340 same unplaced bytes as Debug, 5 error messages and Formatter::pad verified')
    print('rejected 326 code mutations, 11 shifted references, 8 wrong lengths and 5 changed pointers')
    raw = (json.dumps(dict(sha256=sha, collector=a, inspect_err=x), separators=(',', ':'), sort_keys=True)+'\n').encode()
    path = Path(__file__).with_name('evidence.json')
    if args.write:
        path.write_bytes(raw)
    require(path.read_bytes() == raw, 'export drift')
    print('two matching exports per variant', digest(raw))


if __name__ == '__main__':
    main()
