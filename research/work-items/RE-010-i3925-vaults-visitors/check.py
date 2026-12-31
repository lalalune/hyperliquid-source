"""Rebuild and place the node #115 VaultRelationship MessagePack visitors."""
import argparse
import io
import json
import re
import runpy
import struct
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

ROOT = Path.cwd()
WORK = ROOT / 'research/work-items'
BASE = WORK / 'RE-008-alt-oracle-hip3-template'
PACKET = 'research/work-items/RE-010-i3925-vaults-visitors'
HERE = ROOT / PACKET
prior = runpy.run_path(str(WORK / 'RE-010-i3925-vaults-borrowed-parents/check.py'))
v, reg, extents, frame = (prior[k] for k in ('v', 'reg', 'extents', 'frame'))
MAP = (0x2862730, 0x4444750, 0x4d623a0)
SEQ = (0x2863fa0, 0x44453d0, 0x4d63120)
GROUPS = {2786: MAP, 556: SEQ}
ROLE = {
    2786: {0: 'type', 1: 'data', 2: 1910, 3: 1553, 5: 19, 6: 'missing',
           7: 154, 8: 'VaultRelationship', 9: 'variants', 10: 738, 14: 2074,
           22: 'Child', 23: 1943, 28: 512, 29: 445, 30: 4972, 32: 'Normal',
           39: 3185, 45: 'duplicate', 58: 139, 69: 'resume', 70: 'panic'},
    556: {0: 1769, 1: 'VaultRelationship', 2: 'Child', 3: 1943,
          5: 'Normal', 7: 4972, 8: 'expected', 9: 93},
}
LITERALS = {k: k.encode() for k in ('type', 'data', 'VaultRelationship', 'Normal', 'Child')}
LITERALS.update(missing=b'\x0fmissing field `\xc0\x01`\0', duplicate=b'\x11duplicate field `\xc0\x01`\0')
EXPECTED = b'adjacently tagged enum VaultRelationship'


def one(items):
    x, = set(items)
    return x


def refs(data):
    elf = ELFFile(io.BytesIO(data))
    rela = elf.get_section_by_name('.rela.dyn').data()
    return {a: b for a, kind, b in struct.iter_unpack('<QQq', rela) if kind == 8}


def read(data, a, n):
    return v.va_bytes(data, a, n)


def relative(data, field):
    return field + 4 + struct.unpack('<i', read(data, field, 4))[0]


def variant_array(data, rel, a):
    result = []
    for i in range(3):
        ptr = a + 16*i
        zero, n = struct.unpack('<QQ', read(data, ptr, 16))
        assert zero == 0 and n in (5, 6)
        result.append(read(data, rel[ptr], n))
    assert result == [b'normal', b'child', b'parent']
    return [rel[a+i] for i in (0, 16, 32)]


def expected(data, rel, a):
    assert read(data, a, 32) == struct.pack('<4Q', 0, 0, 1, 0)
    fn = rel[a+24]
    assert read(data, relative(data, fn+14), len(EXPECTED)) == EXPECTED
    return fn


def objects(out, wanted):
    for path in sorted((out/'release/deps').glob('alt_state_decode_bin-*.rcgu.o')):
        obj = path.read_bytes()
        if not obj.startswith(b'\x7fELF') or not any(k in obj for k in wanted):
            continue
        elf = ELFFile(io.BytesIO(obj))
        tab = elf.get_section_by_name('.symtab')
        for sym in tab.iter_symbols():
            if not sym['st_size'] or sym['st_info']['type'] != 'STT_FUNC':
                continue
            if wanted == [b'VaultRelationship']:
                if sym['st_size'] not in GROUPS or 'VaultRelationship' not in sym.name:
                    continue
            elif sym.name.encode() not in wanted:
                continue
            sec = elf.get_section(sym['st_shndx'])
            assert sym['st_value'] == 0 and sym['st_size'] == sec.data_size
            rela = elf.get_section_by_name('.rela'+sec.name)
            slots = []
            for r in rela.iter_relocations() if rela else ():
                s = tab.get_symbol(r['r_info_sym'])
                assert r['r_info_type'] in (2, 4, 9), (sym.name,r)
                slots.append(dict(offset=r['r_offset'], type=r['r_info_type'], addend=r['r_addend'],
                                  symbol=s.name or elf.get_section(s['st_shndx']).name))
            yield sym.name, sec.data(), slots


def build(out):
    data = (out/'release/alt_state_decode_bin').read_bytes()
    fdes, rel = extents(data), refs(data)
    tab = ELFFile(io.BytesIO(data)).get_section_by_name('.symtab')
    visitors, names = {}, {}
    for name, body, slots in objects(out, [b'VaultRelationship']):
        n = len(body)
        if n not in GROUPS:
            continue
        assert n not in visitors and ('visit_map' if n == 2786 else 'visit_seq') in name
        sym, = tab.get_symbol_by_name(name)
        a = sym['st_value']
        assert sym['st_size'] == fdes[a]['end']-a == n
        roles = {slots[i]['symbol']: k for i, k in ROLE[n].items()}
        for r in slots:
            assert r['addend'] == -4
            role = r['role'] = roles[r['symbol']]
            x = relative(data, a+r['offset'])
            if isinstance(role, int):
                assert fdes[x]['end']-x == role
                assert names.setdefault(role, r['symbol']) == r['symbol']
            elif role in LITERALS:
                assert read(data, x, len(LITERALS[role])) == LITERALS[role]
            elif role == 'variants':
                variant_array(data, rel, x)
            elif role == 'expected':
                fn = expected(data, rel, x)
                assert fdes[fn]['end']-fn == 25
                names[25], = [s.name for s in tab.iter_symbols()
                              if s['st_value'] == fn and s['st_size'] == 25]
            elif role == 'panic':
                assert 'panic_in_cleanup' in r['symbol'] and r['type'] == 9
                names[20] = r['symbol']
            else:
                assert role == 'resume' and r['symbol'] == '_Unwind_Resume'
        assert masked(body, slots, read(data, a, n))
        visitors[n] = name, body, slots, fdes[a]
    assert set(visitors) == set(GROUPS)
    helpers = {len(b): (b, rs) for s, b, rs in objects(out, [s.encode() for s in names.values()])
               if s in names.values()}
    assert set(helpers) == set(names), set(names)-set(helpers)
    return data, visitors, helpers


def masked(body, slots, other):
    mask = v.mask_of(slots)
    return len(other) == len(body) and all(x == other[i] or i in mask for i, x in enumerate(body))


def hits(data, fdes, body, slots):
    return sorted(x for x, f in fdes.items() if f['end']-x == len(body)
                  and masked(body, slots, read(data, x, len(body))))


def predict(data, fdes, helpers):
    # No reference to the visitors' displacements. Identify helper twins by their own edges.
    rel = refs(data)
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True

    def size(a):
        return fdes[a]['end']-a if a in fdes else 0

    def decode(a):
        assert a not in MAP + SEQ
        return cs.disasm(read(data, a, size(a)), a)

    def leas(a):
        return {i.address+i.size+i.disp for i in decode(a) if i.mnemonic == 'lea' and 'rip' in i.op_str}

    def calls(a):
        return [i.operands[0].imm for i in decode(a)
                if i.mnemonic == 'call' and i.operands[0].type == capstone.CS_OP_IMM]

    options = {n: hits(data, fdes, *h) for n, h in helpers.items()}
    for n in (1910, 1553, 1943, 512, 4972, 3185):
        assert len(options[n]) == 3
    def literal_list(lit):
        return [m.start() for m in re.finditer(re.escape(lit), data)
                if m.start() < 0x1000000 and read(data, m.start(), len(lit)) == lit]

    enum = literal_list(b'VaultRelationshipnormalchildparent')
    normal = literal_list(b'NormalChild')
    assert len(enum) == len(normal) == 3
    tag_refs = leas(0x2863220)
    assert size(0x2863220) == 2816 and enum[0] in tag_refs
    tables = sorted(ptr-24 for ptr, fn in rel.items() if fn in options[25]
                    and read(data, relative(data, fn+14), 40) == EXPECTED
                    and read(data, ptr-24, 32) == struct.pack('<4Q', 0, 0, 1, 0))
    assert len(tables) == 5, tables
    results = []
    for idx, a in enumerate(MAP):
        dest = {n: options[n][idx] for n in (1910, 1553, 1943, 512, 4972, 3185)}
        dest.update(VaultRelationship=enum[idx], Normal=normal[idx], Child=normal[idx]+6)
        for key in ('type', 'data'):
            dest[key] = one(x for x in tag_refs if read(data, x, 4) == LITERALS[key])
        for key in ('missing', 'duplicate'):
            dest[key] = one(literal_list(LITERALS[key]))
        arr = one(x for x, y in rel.items() if y == enum[idx]+17
                  and rel.get(x+16) == y+6 and rel.get(x+32) == y+11)
        dest['expected'] = prior['prior']['nearest'](tables, arr)
        fn = expected(data, rel, dest['expected'])
        ptrs = variant_array(data, rel, arr)
        dest['variants'] = arr
        matchers = {x for x in fdes if size(x) == 307 and arr in leas(x)}
        dest[1769] = one(x for x in options[1769] if matchers.intersection(calls(x)))
        dest[738] = one(x for x in fdes if size(x) in (723, 738)
                        and calls(x).count(dest[1769]) == 2)
        dest[93] = one(set(calls(dest[3185])) & set(options[93]))
        dest[2074] = one(x for x in options[2074] if 0 < dest[93]-x < 4096)
        parent = dest[4972]
        for n in (154, 139):
            dest[n] = one(set(calls(parent)) & set(options[n]))
        dest[19] = one(leas(parent) & set(options[19]))
        assert dest[1553] in calls(parent)
        dest[445] = prior['prior']['nearest'](options[445], a)
        if idx < 2:
            sibling = (0x2863220, 0x4443c50)[idx]
            assert dest[445] in calls(sibling) and arr in leas(sibling)
        dest['resume'] = one(x for x in calls(parent) if read(data, x, 2) == b'\xff\x25')
        dest['panic'] = one(i.address+i.size+i.disp for i in decode(parent)
                            if i.mnemonic == 'call' and 'rip' in i.op_str
                            and rel.get(i.address+i.size+i.disp) in options[20])
        for n in options.keys()-{20, 25}:
            assert (dest[n] in options[n]) == (n != 738 or idx != 1)
        results.append((dest, sorted(matchers), ptrs, fn))
    return results, options, tables


def unwind(local, src, target, dst):
    old, new = frame(local, src, 'fde'), frame(target, dst, 'fde')
    cie, actual = frame(local, src, 'cie'), frame(target, dst, 'cie')
    # Check the CIE back pointer and the pcrel initial_location and LSDA.
    lsda = b''
    for mem, f in ((local, src), (target, dst)):
        base = f['fde']
        assert base+4-struct.unpack('<I', read(mem, base+4, 4))[0] == f['cie']
        assert relative(mem, base+8)-4 == f['start']
    moved = bytearray(old)
    struct.pack_into('<Ii', moved, 4, dst['fde']+4-dst['cie'], dst['start']-dst['fde']-8)
    if src['lsda'] is None:
        assert dst['lsda'] is None and cie == actual
    else:
        assert cie[:19] == actual[:19] and cie[23:] == actual[23:]
        assert cie[18] == 0x9b and old[16] == 4
        struct.pack_into('<i', moved, 17, dst['lsda']-dst['fde']-17)
        for mem, f in ((local, src), (target, dst)):
            assert relative(mem, f['fde']+17)-4 == f['lsda']
        # Omitted LPStart, indirect pcrel sdata4 types, one-byte ULEB type-table offset.
        header = read(local, src['lsda'], 5)
        assert header == bytes.fromhex('ff9b5d0157')
        # The -1 action refers to a zero-terminated filter at the type-table base.
        lsda = read(local, src['lsda'], 3+header[2]+1)
        assert lsda == read(target, dst['lsda'], len(lsda))
        assert lsda[5+header[4]:] == bytes.fromhex('7f00000000')
    assert moved == new
    return dict(fde=new.hex(), cie=actual.hex(), lsda=lsda.hex())


def place(body, slots, start, dest):
    code = bytearray(body)
    for r in slots:
        pos = r['offset']
        assert code[pos:pos+4] == bytes(4)
        struct.pack_into('<i', code, pos, dest[r['role']]+r['addend']-start-pos)
    return bytes(code)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', nargs=2, type=Path)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    assert len({p.resolve() for p in args.dirs}) == 2
    local, visitors, helpers = build(args.dirs[0])
    assert (local, visitors, helpers) == build(args.dirs[1])
    target = v.load_target()
    fdes = extents(target)
    print(v.TARGET_SHA256, 'two equal builds', v.sha(local))
    census = json.loads((BASE/'census.json').read_bytes())
    assert census['target_sha256'] == v.TARGET_SHA256
    rows = {w['start']: w for w in census['windows']}
    blank = bytearray(target)
    text = ELFFile(io.BytesIO(target)).get_section_by_name('.text')
    for n, starts in GROUPS.items():
        name, body, slots, src = visitors[n]
        assert hits(target, fdes, body, slots) == list(starts)
        for a in starts:
            w = rows[a]
            assert w['end'] == fdes[a]['end'] == a+n and w['component'] == 'vaults'
            assert v.sha(body) == w['body_sha256']
            assert (BASE/'bodies.bin').read_bytes()[w['offset']:w['offset']+n] == body
            assert w['relocations'] == [{k: r[k] for k in ('offset', 'type', 'addend')} for r in slots]
            offset = text['sh_offset'] + a - text['sh_addr']
            assert target[offset:offset+n] == read(target, a, n)
            for r in slots:
                x = offset+r['offset']
                blank[x:x+4] = bytes(4)
    proof, choices, tables = predict(bytes(blank), fdes, helpers)
    assert (proof, choices, tables) == predict(target, fdes, helpers)
    print('Same predictions with 249 blanked operands. Expected vtables', *map(hex, tables))
    print('Helper bytes and masked FDE counts', sorted((n,len(c)) for n,c in choices.items()))
    registry = reg.load()['windows']
    records, updates, packed = [], [], b''
    for n, starts in GROUPS.items():
        name, body, slots, src = visitors[n]
        for i, a in enumerate(starts):
            dest, matchers, pointers, expect = proof[i]
            code = place(body, slots, a, dest)
            raw = read(target, a, n)
            assert code == raw and hits(target, fdes, code, []) == [a]
            assert v.sha(code) == rows[a]['target_body_sha256']
            assert place(body, slots, a, proof[(i+1)%3][0]) != raw
            assert not masked(body, slots, raw[1:]) and not masked(body, slots, read(target, a+1, n))
            assert not masked(body, slots, bytes([raw[0]^1])+raw[1:])
            for r in slots:
                bad = dict(dest)
                bad[r['role']] += 1
                assert place(body, slots, a, bad) != raw
            saved = unwind(local, src, target, fdes[a])
            evidence = [dict(r, destination=dest[r['role']]) for r in slots]
            records.append(dict(start=a, end=a+n, symbol=name, slots=evidence,
                                object_sha256=v.sha(body), placed_sha256=v.sha(code),
                                raw_before=sum(x==y for x,y in zip(body,raw)), raw_after=n,
                                matcher_candidates=matchers, variant_pointers=pointers,
                                expected_method=expect, target_frame=fdes[a], unwind=saved))
            print(hex(a), hex(a+n), 'equal', records[-1]['raw_before'], '->', n,
                  'slots', len(slots), 'FDE', hex(fdes[a]['fde']), 'LSDA', len(saved['lsda'])//2,
                  'wrong twin, shifted, short, bit flip, wrong placements rejected')
            old, = [w for w in registry if w['target']=='node115' and w['start'] < a+n and w['end'] > a]
            if old.get('placement_evidence') == PACKET+'/records.json':
                old = old['prior_candidate']
            assert old['id'] == f'node115-alt-decode12-{a:x}' and old['component'] == 'vaults'
            assert old['source']['body_sha256'] == v.sha(body) and old['end'] == a+n
            assert old['target_body_sha256'] == v.sha(code) and old['start'] == a
            source = dict(path=PACKET+'/placed.bin', encoding='binary', offset=len(packed),
                          length=n, body_sha256=v.sha(code))
            update = dict(old, source=source, prior_candidate=old,
                          placement_evidence=PACKET+'/records.json',
                          boundary_basis='Complete #115 FDE, two ThinLTO builds, held-out placement and unwind comparison in RE-010-i3925-vaults-visitors')
            del update['relocations']
            updates.append(update)
            packed += code
    assert len(packed) == 10026 and sum(len(r['slots']) for r in records) == 249
    doc = dict(target_sha256=v.TARGET_SHA256, helper_masked_hits=choices,
               expected_vtables=tables, records=records)
    files = {'placed.bin': packed, 'records.json': (json.dumps(doc, indent=1, sort_keys=True)+'\n').encode()}
    for path, content in files.items():
        if args.write:
            (HERE/path).write_bytes(content)
        assert (HERE/path).read_bytes() == content
    if args.register:
        reg.replace_windows(updates, evidence={PACKET+'/'+k:v.sha(b) for k,b in files.items()})


if __name__ == '__main__':
    main()
