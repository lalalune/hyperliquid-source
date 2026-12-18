"""Place VaultRelationship byte-sequence readers from compiled objects and independent edges."""
import argparse
import io
import json
import runpy
import struct
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

PACKET = 'research/work-items/RE-010-i3925-vaults-byte-seq'
HERE = Path(PACKET)
prior = runpy.run_path('research/work-items/RE-010-i3925-vaults-visitors/check.py')
v, reg, extents, read, relative, one, hits, masked, place, unwind = (
    prior[k] for k in 'v reg extents read relative one hits masked place unwind'.split())
BASE = prior['BASE']
STARTS = (0x2863d20, 0x4445240, 0x4d62e90)
CALLERS = (0x1994cc0, 0x31bebb0, 0x4add620)
ROLES = ('seed', 'expected', 'length', 'expected', 'length', 'index', 'table',
         'unexpected', 'display', 'invalid', 'custom', 'location', 'overflow')
INLINE = ('expected', 'length', 'expected', 'length', 'enum', 'child', 'unit', 'enum',
          'normal', 'unit', 'parent', 'unexpected', 'display', 'type', 'custom', 'index',
          'table', 'unexpected', 'display', 'invalid', 'custom', 'location', 'overflow')
PARENT = b'struct variant VaultRelationship::Parent'
TYPE = b'\x0einvalid type: \xc0\x0b, expected \xc0\0'
UNIT = b'\runit variant \xc0\x02::\xc0\0'
INDEX = b'variant index 0 <= i < 3'
INVALID = b'\x0finvalid value: \xc0\x0b, expected \xc0\0'
SUFFIX = b'serde_core/src/de/value.rs'


def location(data, rel, ptr, inline=False):
    n, line, col = struct.unpack('<QII', read(data, ptr+8, 16))
    assert (line, col) == (1098 if inline else 1096, 17)
    path = read(data, rel[ptr], n)
    assert (inline and path.endswith(b'/core/src/de/value.rs')) or path.endswith(SUFFIX) or path.endswith(b'serde_core-1.0.229/src/de/value.rs')
    return n


def build(out, n):
    data = (out/'release/alt_state_decode_bin').read_bytes()
    fdes, rel = extents(data), prior['refs'](data)
    tab = ELFFile(io.BytesIO(data)).get_section_by_name('.symtab')
    prior['GROUPS'].setdefault(n, STARTS)
    (name, body, slots), = [row for row in prior['objects'](out, [b'VaultRelationship'])
                            if len(row[1]) == n]
    assert all(x in name for x in ('visit_seq', 'SeqDeserializer', 'Copied', 'rmp_serde'))
    sym, = tab.get_symbol_by_name(name)
    a = sym['st_value']
    assert sym['st_size'] == fdes[a]['end']-a == n
    assert masked(body, slots, read(data, a, n))
    names = {}
    for r, role in zip(slots, ROLES if n==398 else INLINE, strict=True):
        r['role'] = role
        assert r['addend'] == -4
        assert names.setdefault(role, r['symbol']) == r['symbol']
        x = relative(data, a+r['offset'])
        if role == 'index':
            assert read(data, rel[x], 24) == INDEX and read(data, x+8, 8) == struct.pack('<Q', 24)
        if role == 'invalid':
            assert read(data, x, len(INVALID)) == INVALID
        if role == 'table':
            assert read(data, x, 32) == struct.pack('<4Q', 0, 16, 8, 0)
            method = rel[x+24]
            names['method'] = one(s.name for s in tab.iter_symbols() if s['st_value']==method and s['st_size']==23)
        if role == 'expected':
            prior['expected'](data, rel, x)
        if role == 'location':
            location(data, rel, x, n==650)
        if role in ('enum', 'child', 'normal', 'type'):
            lit = dict(enum=b'VaultRelationship', child=b'Child', normal=b'Normal', type=TYPE)[role]
            assert read(data,x,len(lit)) == lit
        if role == 'parent':
            assert read(data,x,32)==struct.pack('<4Q',0,0,1,0)
            assert read(data,relative(data,rel[x+24]+14),len(PARENT)) == PARENT
    assert 'panic_const_add_overflow' in names['overflow'] and 'Unexpected' in names['unexpected']
    if n == 398:
        assert 'next_element_seed' in names['seed']
    else:
        assert 'UntaggedUnitVisitor' in names['unit']
    keys = {s: k for k, s in names.items()}
    helpers = {keys[s]: (b, rs) for s,b,rs in prior['objects'](out, [s.encode() for s in keys])
               if s in keys}
    special = dict(seed=353) if n == 398 else dict(unit=105)
    assert {k: len(b) for k,(b,rs) in helpers.items()} == dict(
        **special, length=93, custom=154, unexpected=705, display=16, overflow=25, method=23)
    if n == 398:
        unit = helpers['seed'][1][2]['symbol']
        assert 'UntaggedUnitVisitor' in unit and 'visit_u8' in unit
        (_, b, rs), = prior['objects'](out, [unit.encode()])
        assert len(b) == 108
        helpers['unit108'] = b, rs
    return data, name, body, slots, fdes[a], helpers


def predict(data, fdes, helpers):
    rel = prior['refs'](data)
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True

    def size(a):
        return fdes[a]['end'] - a

    def edges(a):
        assert a not in STARTS
        for i in cs.disasm(read(data, a, size(a)), a):
            if 'rip' in i.op_str:
                yield i.address+i.size+i.disp
            if i.mnemonic == 'call' and i.operands[0].type == capstone.CS_OP_IMM:
                yield i.operands[0].imm

    options = {k: hits(data, fdes, *h) for k,h in helpers.items()}
    got = {k: one(x for x,y in rel.items() if y == one(options[k])) for k in ('overflow','unexpected')}
    invalid = data.index(INVALID)
    assert data.count(INVALID) == 1 and read(data, invalid, len(INVALID)) == INVALID
    rows = []
    for i, caller in enumerate(CALLERS[:len(STARTS)]):
        assert size(caller) == 2137
        seq = prior['SEQ'][i]
        for offset, expected in ((0x135, prior['MAP'][i]), (0x1fe, seq), (0x534, STARTS[i])):
            assert read(data, caller+offset, 1) == b'\xe8'
            assert relative(data, caller+offset+1) == expected
        assert size(seq) == 556
        refs = list(edges(seq))
        enum, child, normal = refs[1], refs[2], refs[5]
        assert read(data, enum, 17) == b'VaultRelationship' and child == normal+6
        assert read(data, normal-24, 35) == INDEX+b'NormalChild'
        table, length = refs[8:10]
        prior['expected'](data, rel, table)
        assert length in options['length']
        dest = dict(got, invalid=invalid, expected=table, length=length)
        for key in ('display','custom'):
            dest[key] = one(set(edges(length)).intersection(options[key]))
        dest['index'] = one(x for x,y in rel.items() if y == normal-24
                            and read(data,x+8,8)==struct.pack('<Q',24))
        dest['table'] = one(x-24 for x,y in rel.items() if y in options['method']
                            and abs(x-24-dest['index']) < 2048
                            and read(data,x-24,32)==struct.pack('<4Q',0,16,8,0))
        if i == 2:
            # The first build provides a second ABI for the same unit visitor.
            def unit_match(a):
                refs = list(edges(a))
                if refs[-1] != dest['custom'] or dest['display'] not in refs:
                    return False
                method = rel[refs[0]+24]
                return any(read(data,x,len(UNIT))==UNIT for x in edges(method) if x<0x1000000)

            unit = one(a for a in options['unit108'] if unit_match(a))
            parent = one(x-24 for x,y in rel.items()
                         if abs(x-table)<2048 and y in fdes and size(y)==25
                         and read(data,x-24,32)==struct.pack('<4Q',0,0,1,0)
                         and read(data,relative(data,y+14),len(PARENT))==PARENT)
            locations = [x for x,y in rel.items() if y<0x1000000
                         and read(data,x+8,16)==struct.pack('<QII',64,1096,17)
                         and read(data,y,64).endswith(SUFFIX)]
            loc = one(x for x in locations if abs(x-dest['index'])<8192)
            assert location(data,rel,loc)==64
            typ = data.index(TYPE)
            assert data.count(TYPE)==1 and read(data,typ,len(TYPE))==TYPE
            dest.update(unit=unit, parent=parent, type=typ, location=loc,
                        enum=enum, child=child, normal=normal)
            rows.append(dict(destinations=dest, unit_edges=list(edges(unit)), caller=caller,
                             sibling=seq, method=rel[dest['table']+24], location_options=locations))
            continue
        seed = dest['seed'] = one(a for a in fdes if size(a)==353
                                  and {enum, normal, child}.issubset(edges(a)))
        calls = list(edges(seed))
        assert calls[:2] == [enum,child] and calls[3:5] == [enum,normal]
        assert calls[2] == calls[5] and calls[-1] == got['overflow']
        assert {dest[k] for k in ('display','unexpected','custom')}.issubset(edges(calls[6]))
        dest['location'] = calls[-2]
        assert location(data,rel,calls[-2]) == 64
        b, rs = helpers['seed']
        diff = [j for j,(x,y) in enumerate(zip(b,read(data,seed,len(b))))
                if j not in v.mask_of(rs) and x!=y]
        assert diff == ([], [137,145,215,223])[i]
        rows.append(dict(destinations=dest, seed_edges=calls, seed_nonreloc_diffs=diff,
                         caller=caller, sibling=seq, method=rel[dest['table']+24]))
    return rows, options


def check_census(a, w, body, slots):
    assert w['end'] == a+398 and w['component'] == 'vaults'
    assert v.sha(body) == w['body_sha256']
    assert (BASE/'bodies.bin').read_bytes()[w['offset']:w['offset']+398] == body
    assert w['relocations'] == [{k:r[k] for k in ('offset','type','addend')} for r in slots]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', nargs=4, type=Path)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    assert len({p.resolve() for p in args.dirs}) == 4
    target = v.load_target()
    fdes = extents(target)
    builds, helpers = {}, {}
    for n, offset, starts in ((398,0,STARTS[:2]), (650,2,STARTS[2:])):
        result = build(args.dirs[offset], n)
        assert result == build(args.dirs[offset+1], n)
        local, name, body, slots, src, callees = result
        builds[n] = result
        for k,(b,rs) in callees.items():
            assert helpers.setdefault(k,(b,rs))[0] == b
        print(v.TARGET_SHA256, n, 'equal builds', v.sha(local))
        assert hits(target,fdes,body,slots) == list(starts)
    census = json.loads((BASE/'census.json').read_bytes())
    assert census['target_sha256'] == v.TARGET_SHA256
    rows = {w['start']:w for w in census['windows']}
    blank = bytearray(target)
    text = ELFFile(io.BytesIO(target)).get_section_by_name('.text')
    for a in STARTS:
        n = fdes[a]['end']-a
        _, _, body, slots, _, _ = builds[n]
        if n==398:
            check_census(a, rows[a], body, slots)
        off = text['sh_offset']+a-text['sh_addr']
        assert target[off:off+n] == read(target,a,n)
        for r in slots:
            x = off+r['offset']
            blank[x:x+4] = bytes(4)

    proof, options = predict(bytes(blank), fdes, helpers)
    assert (proof, options) == predict(target, fdes, helpers)
    print('Same predictions with all 49 operands erased. Masked helper hits',
          {k:len(x) for k,x in sorted(options.items())})
    registry = reg.load()['windows']
    records, updates, packed = [], [], b''
    for i,a in enumerate(STARTS):
        n = fdes[a]['end']-a
        local, name, body, slots, src, _ = builds[n]
        dest = proof[i]['destinations']
        code = place(body, slots, a, dest)
        raw = read(target, a, n)
        assert code == raw and hits(target,fdes,code,[]) == [a]
        if n==398:
            assert v.sha(code) == rows[a]['target_body_sha256']
        assert place(body,slots,a,dict(dest,expected=proof[(i+1)%3]['destinations']['expected'])) != raw
        assert not masked(body, slots, raw[1:]) and not masked(body, slots, read(target,a+1,n))
        assert not masked(body, slots, bytes([raw[0]^1])+raw[1:])
        for r in slots:
            bad = dict(dest)
            bad[r['role']] += 1
            assert place(body,slots,a,bad) != raw
        frame = unwind(local,src,target,fdes[a])
        records.append(dict(start=a,end=a+n,symbol=name,slots=slots,proof=proof[i],
                            object_sha256=v.sha(body),placed_sha256=v.sha(code),
                            raw_before=sum(x==y for x,y in zip(body,raw)),raw_after=len(code),
                            target_frame=fdes[a],unwind=frame))
        print(hex(a),hex(a+n),records[-1]['raw_before'],'->',len(code),
              'FDE',hex(fdes[a]['fde']),'seed differences',proof[i].get('seed_nonreloc_diffs','inline'),
              'wrong twin, short, shifted, bit flip and changed destinations rejected')
        existing = [w for w in registry if w['target']=='node115' and w['start']<a+n and w['end']>a]
        source = dict(path=PACKET+'/placed.bin',encoding='binary',offset=len(packed),
                      length=len(code),body_sha256=v.sha(code))
        basis = 'Complete #115 FDE, two ThinLTO builds, independent placement and unwind comparison in RE-010-i3925-vaults-byte-seq'
        old, = existing
        if old.get('placement_evidence') == PACKET+'/records.json':
            old = old['prior_candidate']
        expected = f'node115-alt-decode12-{a:x}' if n == 398 else 'node115-l1-vault-reader-4d62e90'
        assert old['id'] == expected and old['component'] == 'vaults'
        assert old['source']['body_sha256'] == v.sha(body) and old['end']==a+n
        assert old['target_body_sha256'] == v.sha(code) and old['start']==a
        update = dict(old,source=source,prior_candidate=old,
                      placement_evidence=PACKET+'/records.json',boundary_basis=basis)
        del update['relocations']
        updates.append(update)
        packed += code
    assert len(packed)==1446 and sum(len(r['slots']) for r in records)==49
    doc = dict(target_sha256=v.TARGET_SHA256,helper_masked_hits=options,records=records)
    files = {'placed.bin':packed, 'records.json':(json.dumps(doc,indent=1,sort_keys=True)+'\n').encode()}
    for path,content in files.items():
        if args.write:
            (HERE/path).write_bytes(content)
        assert (HERE/path).read_bytes() == content
    if args.register:
        reg.replace_windows(updates,evidence={PACKET+'/'+k:v.sha(b) for k,b in files.items()})


if __name__ == '__main__':
    main()
