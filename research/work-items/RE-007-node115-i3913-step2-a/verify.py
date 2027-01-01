#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-007 / #3913. Compare two complete ET_REL functions with the ledger FDE."""
from collections import Counter
import hashlib
import io
import json
from pathlib import Path
import platform
import re
import struct
import sys

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

P = Path(__file__).resolve().parent
ROOT = P.parents[2]
W = ROOT / 'work/i3913-step2-a'
OLD = W / 'input/research/work-items/RE-004-fees-indexed-distribution'
sys.path.insert(0, str(W / 'input/tools'))
import fees_credit_distribution_115 as ref

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x3c1ae50, 0x3c1b378
SITE = {33: ref.LOC_SUB, 45: ref.LOC_ADD}
FUNCS = {'4hash': ref.S_HASH, '4find': ref.S_FIND, '8user_row': ref.S_ENTRY,
         '13recipient_row': ref.S_ENTRY_KEYED, '5entry': ref.S_INNER,
         '6ensure': ref.S_CELL, '10row_credit': ref.F_CREDIT, '16credit_secondary': ref.F_CREDIT}
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True


def sha(b):
    return hashlib.sha256(b).hexdigest()


def record(b):
    return dict(length=len(b), sha256=sha(b), raw=b.hex())


def decode(b, va=START):
    code = list(MD.disasm(b, va))
    assert sum(i.size for i in code) == len(b)
    starts = {i.address for i in code}
    for i in code:
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].type == cs.x86.X86_OP_IMM and i.operands[0].imm in starts
    return code


def listing(code):
    return [[hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str] for i in code]


def refs(code):
    fields = {}
    for i in code:
        if i.mnemonic == 'call' and i.operands[0].type == cs.x86.X86_OP_IMM:
            assert i.imm_size == 4
            fields[i.address - START + i.imm_offset] = (4, i.operands[0].imm)
        for op in i.operands:
            if op.type == cs.x86.X86_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP:
                # Capstone 5.0.7 reports size 2 for some 66-prefixed SSE
                # operands. Verify the actual final signed disp32 instead.
                assert i.disp_offset + 4 == i.size
                assert struct.unpack_from('<i', i.bytes, i.disp_offset)[0] == op.mem.disp
                fields[i.address - START + i.disp_offset] = (
                    9 if i.mnemonic == 'call' else 2, i.address + i.size + op.mem.disp)
    return fields


def get_obj(name):
    raw = (W / name / 'ledger.o').read_bytes()
    elf = ELFFile(io.BytesIO(raw))
    assert (elf['e_type'], elf['e_machine']) == ('ET_REL', 'EM_X86_64')
    return elf


def symbol(elf, name):
    table = elf.get_section_by_name('.symtab')
    sym, = [s for s in table.iter_symbols() if s['st_info'].type == 'STT_FUNC' and name+'17h' in s.name]
    sec = elf.get_section(sym['st_shndx'])
    assert sym['st_value'] == 0 and sym['st_size'] == sec.data_size
    fields = []
    for r in elf.get_section_by_name('.rela' + sec.name).iter_relocations():
        s = table.get_symbol(r['r_info_sym'])
        owner = elf.get_section(s['st_shndx']) if isinstance(s['st_shndx'], int) else None
        pos = r['r_offset']
        assert r['r_addend'] == -4 and sec.data()[pos:pos+4] == bytes(4)
        field = dict(offset=pos, width=4, kind=r['r_info_type'], addend=r['r_addend'],
                     symbol=s.name or owner.name, symbol_index=r['r_info_sym'])
        if field['kind'] == 2:
            data = owner.data()[s['st_value']:]
            if field['symbol'].startswith('.LCPI'):
                size = 16 if 'cst16' in owner.name else 8
                field['pool'] = data[:size].hex()
            else:
                assert owner.name.startswith('.data.rel.ro') and len(data) == 24
                field['location'] = data.hex()
        fields.append(field)
    return sym, sec.data(), fields


def resolve(field, img):
    name, kind = field['symbol'], field['kind']
    if kind == 9:
        assert 'report_1156report' in name
        return ref.HOOK_SLOT
    if kind == 4:
        dest, = [va for suffix, va in FUNCS.items() if suffix+'17h' in name]
        return dest
    assert kind == 2
    if 'pool' in field:
        value = bytes.fromhex(field['pool'])
        dest, = [a for a in ref.CONST.values() if img.read(a, len(value)) == value]
        return dest
    line, col = struct.unpack_from('<II', bytes.fromhex(field['location']), 16)
    assert col > 0
    return SITE[line]


def place(raw, fields):
    out = bytearray(raw)
    for f in fields:
        off = f['offset']
        assert f['width'] == 4 and f['addend'] == -4 and out[off:off+4] == bytes(4)
        struct.pack_into('<i', out, off, f['dest'] + f['addend'] - (START + off))
    return bytes(out)


def frames(elf, sym, img, target):
    table = elf.get_section_by_name('.symtab')
    e = elf.get_section_by_name('.eh_frame').data()
    r, = [r for r in elf.get_section_by_name('.rela.eh_frame').iter_relocations()
          if table.get_symbol(r['r_info_sym'])['st_shndx'] == sym['st_shndx']]
    assert (r['r_info_type'], r['r_addend']) == (2, 0)
    off = r['r_offset'] - 8
    va = target['fde']
    def size(data, start=0):
        return 4 + struct.unpack_from('<I', data, start)[0]
    def cie(data, start):
        return start + 4 - struct.unpack_from('<I', data, 4)[0]
    src = e[off:off+size(e, off)]
    dst = img.read(va, size(img.read(va, 4)))
    co = cie(src, off)
    cv = cie(dst, va)
    c = e[co:co+size(e, co)]
    assert c == img.read(cv, size(img.read(cv, 4))) and ref.Fdes(img).cie_r_encoding(cv) == 0x1b
    assert struct.unpack_from('<iI', src, 8) == (0, sym['st_size'])
    relocated = bytearray(src)
    struct.pack_into('<Ii', relocated, 4, va + 4 - cv, START - va - 8)
    assert len(src) == len(dst)
    diff = [i for i in range(len(dst)) if relocated[i] != dst[i]]
    return dict(object_offset=off, target_va=va, cie_va=cv, cie=record(c), object=record(src),
                target=record(dst), placed=record(relocated), placed_diff=diff, rela=dict(r.entry))


def subject(img, fdes):
    target = fdes.range_of(START)
    assert (target['start'], target['end'], target['fde']) == (START, END, 0xe513fc)
    b = img.read(START, END-START)
    assert sha(b) == 'c5a225d7da90026d39cdbeb4282736f117c72042e44ee1274a9adaf79109acae'
    calls = []
    for site, start in [(0x3c10bc9, 0x3c10000), (0x4489d83, 0x44896f0)]:
        owner = fdes.range_of(site)
        assert owner['start'] == start
        rows = decode(img.read(start, owner['end']-start), start)
        i, = [i for i in rows if i.address == site]
        assert i.mnemonic == 'call' and i.operands[0].imm == START
        calls.append([owner, listing([i])])
    assert img.relative(ref.HOOK_SLOT) == 0x4524e40
    locs = []
    for a in [ref.LOC_ADD, ref.LOC_SUB]:
        locs.append([ref.decode_location(img, a), img.read(a, 24).hex(), img.relative(a)])
    ref.constants(img)
    # The recipient insertion accepts a live RSI, but overwrites it
    # before reading it. This is not evidence that the key is consumed.
    keyed = fdes.range_of(ref.S_ENTRY_KEYED)
    prefix = decode(img.read(ref.S_ENTRY_KEYED, keyed['end'] - ref.S_ENTRY_KEYED), ref.S_ENTRY_KEYED)[:3]
    assert [i.op_str for i in prefix] == ['rsp, 0x108', 'r8, rdi', 'rsi, qword ptr [rdi]']
    original = decode(b)
    assert len(original) == 293
    return b, dict(extent=target, keyed_prefix=listing(prefix), body=record(b), decoded=listing(original), incoming=calls,
                   locations=locs, got=[ref.HOOK_SLOT, img.relative(ref.HOOK_SLOT)],
                   callees=[fdes.range_of(a) for a in sorted(set(FUNCS.values())|{0x4524e40})])



def outer_regions(target, raw, placed):
    """Check entry, fallback and both late diagnostics using actual branch destinations."""
    left, right = decode(target), decode(placed)
    pre = START + 0x2ea
    # The forward exit of the iterator's pointer-equality test starts
    # fallback. Keep actual code coordinates, including the delta.
    def exit_pc(code):
        i, = [x for x in code if x.address == START + 0x383]
        assert i.mnemonic == 'je'
        return i.operands[0].imm
    ta, cb = exit_pc(left), exit_pc(right)
    assert (ta, cb) == (0x3c1b30a, 0x3c1b30b)
    assert len(placed) == len(raw) == 1321
    def outside(code, post):
        return [x for x in code if x.address < pre or x.address >= post]
    def new_pc(addr):
        assert not pre <= addr < ta
        return addr + int(ta <= addr < END)
    deltas = []
    # Require equality of opcode, addressing and complete operand bytes.
    # Only recompute a branch or RIP displacement when its PC or target
    # moved. Never supply data from this comparison to the Rust candidate.
    for t, c in zip(outside(left, ta), outside(right, cb), strict=True):
        assert (c.address, c.mnemonic, c.size) == (new_pc(t.address), t.mnemonic, t.size)
        if c.bytes == t.bytes:
            continue
        op = t.operands[0]
        if (t.group(cs.CS_GRP_JUMP) or t.mnemonic == 'call') and op.type == cs.x86.X86_OP_IMM:
            index, dest = t.imm_offset, op.imm
            got = c.operands[0].imm
        else:
            mem, = [o.mem for o in t.operands if o.type == cs.x86.X86_OP_MEM and o.mem.base == cs.x86.X86_REG_RIP]
            index, dest = t.disp_offset, t.address + t.size + mem.disp
            got = c.address + c.size + c.disp
        assert index + 4 == t.size and c.bytes[:index] == t.bytes[:index]
        assert got == new_pc(dest)
        assert c.bytes[index:] == struct.pack('<i', got - c.address - c.size)
        deltas.append([hex(t.address), hex(c.address), hex(dest), hex(got)])
    assert len(deltas) == 12
    regions = {}
    for label, a, b, x, y in [('entry', START, pre, START, pre), ('fallback_and_cold', ta, END, cb, START+len(raw))]:
        tcode = [i for i in left if a <= i.address < b]
        ccode = [i for i in right if x <= i.address < y]
        assert tcode[0].address == a and ccode[0].address == x and b - a == y - x
        regions[label] = dict(target=[hex(a), hex(b)], candidate=[hex(x), hex(y)],
            instructions=len(tcode),
            raw_diffs=[i for i in range(b-a) if raw[x-START+i] != target[a-START+i]],
            placed_diffs=[i for i in range(b-a) if placed[x-START+i] != target[a-START+i]])
    assert [len(r['placed_diffs']) for r in regions.values()] == [5, 7]
    print('outside loop: 173 entry and 28 trailing instructions, 12 changed PC-relative fields verified')
    return dict(regions=regions, references=deltas, loop_lengths=[ta-pre, cb-pre])


def controls(raw, fields, placed, published, target):
    # Test the independent decoder against deliberately wrong symbol bindings.
    for j, f in enumerate(fields):
        wrong = fields.copy()
        wrong[j] = dict(f, dest=f['dest']+1)
        mutant = place(raw, wrong)
        assert mutant != placed and Counter(refs(decode(mutant)).values()) != Counter(published.values())
    # Change one internal jump so that it still lands on a valid instruction
    # boundary but bypasses a reporting continuation.
    bad = bytearray(placed)
    struct.pack_into('<i', bad, 0x18a, 0x4cb - 0x18e)
    decode(bad)
    try:
        outer_regions(target, raw, bad)
    except AssertionError:
        pass
    else:
        raise AssertionError('misrouted branch passed')
    # Show that the complete candidate comparison is length-sensitive.
    expected = sha(placed)
    assert all(sha(v) != expected for v in [placed[:-1], placed + bytes(1)])
    # A multiset-only check cannot see exchanged addition/subtraction
    # sites. Explicitly require the branch-specific comparison to catch it.
    swaps = [dict(f) for f in fields]
    a, b = (next(f for f in swaps if f['dest'] == loc) for loc in [ref.LOC_ADD, ref.LOC_SUB])
    a['dest'], b['dest'] = b['dest'], a['dest']
    swapped = place(raw, swaps)
    assert Counter(refs(decode(swapped)).values()) == Counter(published.values())
    try:
        outer_regions(target, raw, swapped)
    except AssertionError:
        pass
    else:
        raise AssertionError('exchanged diagnostic sites passed')
    print('detected swapped Location bindings despite unchanged destination counts')
    print('rejected wrong bindings', len(fields), 'misrouted carry and two extent changes')
    return dict(wrong_destinations=len(fields), wrong_carry=1, location_swap=1, length_changes=2)


def compare(img, fdes):
    target, observed = subject(img, fdes)
    prior = symbol(get_obj('prior'), '10distribute')
    assert sha(prior[1]) == '0dcc6af9784a385319d210fa2c4f8bb581f12038e767c2d3c5bdc59511e22145'
    assert prior[1] == (OLD / 'bodies.bin').read_bytes() and len(prior[1]) == 1264
    baseline = json.loads((P/'baseline.json').read_text())
    row = baseline['row']
    assert (row['start'], row['end'], row['component'], row['comparison_mode']) == (
        START, END, 'fees', 'extent-mismatch')
    assert row['source']['body_sha256'] == sha(prior[1]) and row['target_body_sha256'] == sha(target)
    code_prior = decode(prior[1], 0)
    assert [i.address for i in code_prior if i.mnemonic == 'mov' and i.op_str == 'edi, 1'] == [0x42b, 0x44e]
    credit_fields = [f for f in prior[2] if '16credit_secondary' in f['symbol']]
    assert [(f['offset'] - 2, f['kind']) for f in credit_fields] == [(0x3c5, 9), (0x40c, 9)]
    print('reproduced registered extent mismatch', len(prior[1]), '/', len(target))
    ef = get_obj('a')
    sym, raw, fields = symbol(ef, '10distribute')
    assert (raw, fields) == symbol(get_obj('b'), '10distribute')[1:]
    _, thunk, links = symbol(ef, '10row_credit')
    link, = links
    assert thunk == b'\xe9' + bytes(4) and (link['kind'], link['offset']) == (4, 1)
    assert '16credit_secondary17h' in link['symbol']
    assert len(fields) == 42 and Counter(f['kind'] for f in fields) == {2:24, 4:12, 9:6}
    for f in fields:
        f['dest'] = resolve(f, img)
    placed = place(raw, fields)
    published = refs(decode(target))
    actual = refs(decode(placed))
    assert actual == {f['offset']: (f['kind'], f['dest']) for f in fields}
    assert Counter(actual.values()) == Counter(published.values())
    print('compiled', len(raw), 'instructions', len(decode(placed)), 'references', len(actual))
    assert len(decode(placed)) == 294
    assert [i.address for i in decode(placed) if i.mnemonic == 'xor' and i.op_str == 'edi, edi'] == [
        START+x for x in (0x124, 0x204, 0x21e, 0x23d, 0x4e4, 0x508)]
    assert [off-1 for off, (_, dest) in actual.items() if dest == ref.F_CREDIT] == [0x44f, 0x4c6]
    print('subtraction reports: first argument 1 -> 0, credit calls GOTPCREL -> PLT32')
    print('raw equal', raw == target, 'placed equal', placed == target)
    frame = frames(ef, sym, img, observed['extent'])
    print('placed FDE differences', frame['placed_diff'])
    # Compare independent, complete basic blocks delimited by the same control
    # transfers. No aligned-window statistic for bodies of different sizes.
    blocks = []
    code = decode(target)
    cut = {START, START+0x2ea}
    for i in code:
        if i.group(cs.CS_GRP_JUMP):
            cut.add(i.operands[0].imm)
            cut.add(i.address + i.size)
    boundary = sorted(a-START for a in cut if a <= START+0x2ea)
    for lo, hi in zip(boundary, boundary[1:]):
        diff = [k for k in range(lo, hi) if placed[k] != target[k]]
        blocks.append(dict(first=hex(START+lo), end=hex(START+hi),
                           raw_equal=raw[lo:hi] == target[lo:hi], placed_diff=diff))
    print('entry to total check', len(blocks), 'blocks. differing byte offsets',
          [hex(k) for b in blocks for k in b['placed_diff']])
    assert frame['placed_diff'] == [12, 52]
    assert sha(raw) == 'd59a1aa69bdf2b63c638a9e4d2be6820917578a9706396be4c654f96135c9d37'
    checked = outer_regions(target, raw, placed)
    negatives = controls(raw, fields, placed, published, target)
    return placed, dict(target=observed, outside=checked, controls=negatives, prior=dict(body=record(prior[1]), fields=prior[2], decoded=listing(code_prior)),
        candidate=dict(body=record(raw), fields=fields, placed=record(placed), decoded=listing(decode(placed)),
                       frame=frame, tail_adapter=[record(thunk), link]), primary_blocks=blocks,
        raw_equal=raw == target, placed_equal=placed == target, target_refs=published)


def portable(data):
    # Only compare compiler-generated label hashes up to a one-to-one
    # renaming. Preserve suffix indices, full names, and repeated references.
    for kind in ('prior', 'candidate'):
        tokens = {}
        def rename(match):
            key = match.group(1)
            return '<%d>' % tokens.setdefault(key, len(tokens))
        for field in data[kind]['fields']:
            label = field['symbol']
            if label.startswith(('_ZN', '.text._ZN')):
                label = re.sub(r'(?<=17h)([a-f0-9]{16})(?=E$)', rename, label)
            elif label.startswith('.data.rel.ro..Lanon.'):
                label = re.sub(r'(?<=Lanon\.)([a-f0-9]{32})(?=\.[0-9]+$)', rename, label)
            field['symbol'] = label
    return data


def main():
    if not __debug__:
        raise SystemExit("Run with assertions enabled")
    print(P.name, 'issue #3913', platform.machine(), sys.version.split()[0], cs.__version__, elftools.__version__)
    data = (ROOT/ref.BINARY).read_bytes()
    print('node #115', ref.check_digest(data, SHA))
    img = ref.Image(data)
    placed, results = compare(img, ref.Fdes(img))
    results['sha256'] = SHA
    results['historical_input'] = json.loads((P/'baseline.json').read_text())['base']
    results['evidence_inputs'] = {str(path.relative_to(W/'input')): sha(path.read_bytes()) for path in (
        W/'input/tools/fees_credit_distribution_115.py', W/'input/src/node115-fees/indexed-credit/src/lib.rs',
        W/'input/src/node115-fees/indexed-credit/Cargo.lock', W/'input/src/node115-fees/indexed-credit/Cargo.toml',
        OLD/'fixtures.rs', OLD/'distribution.rs', OLD/'replay.py')}
    results['candidate_inputs'] = {file: sha((P/file).read_bytes()) for file in (
        'distribution.rs', 'report.rs', 'build.sh', 'inputs.txt')}
    import traces
    results["behavior"] = traces.check(img, ref.Fdes(img), placed, W/"fixtures", OLD, SITE)
    encoded = (json.dumps(results, indent=2, sort_keys=True)+'\n').encode()
    (W/'records.json').write_bytes(encoded)
    print('records.json', sha(encoded))
    assert portable(json.loads(encoded)) == portable(json.loads((P/'records.json').read_bytes()))
    print('Archived records reproduced modulo compiler label hashes')


if __name__ == '__main__':
    main()
