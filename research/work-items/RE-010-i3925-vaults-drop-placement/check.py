"""RE-010 #3925. Held-out placement of Vault and DepositOutput destructors."""
import argparse
import io
import json
import runpy
import struct
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

WORK = Path('research/work-items')
HERE = WORK / 'RE-010-i3925-vaults-drop-placement'
DEPOSIT = WORK / 'RE-001-i3925-vaults-deposit-output-drop'
VAULT = WORK / 'RE-001-i3925-vaults-vault-drop-glue'
FOLLOWERS = WORK / 'RE-001-i3925-vaults-follower-demotion'
base = runpy.run_path(str(DEPOSIT/'verify.py'))
common = runpy.run_path(str(WORK/'RE-010-i3925-vaults-records/check.py'))
v, reg = base['V'], common['reg'].vreg
extents, frame, read = common['extents'], common['frame'], v.va_bytes
COPIES = (0x30253c0, 0x34aa630, 0x3d09140, 0x3f37f80, 0x44e0b60)
OUTPUT = 0x44e1250
CTOR = 0x44ae320
EXPIRY = 0x3be8660
CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
CS.detail = True


def one(items):
    item, = set(items)
    return item


def section(data, name):
    return ELFFile(io.BytesIO(data)).get_section_by_name(name)


def rel32(data, p):
    return p + struct.unpack('<i', read(data, p, 4))[0]


def relatives(data):
    return {p: d for p, k, d in struct.iter_unpack('<QQq', section(data, '.rela.dyn').data()) if k == 8}


def build(out):
    release = out/'x86_64-unknown-linux-gnu/release'
    mem = (release/'hl_i3925_b2_bin').read_bytes()
    tab = section(mem, '.symtab')
    fdes = extents(mem)
    result, walks = {}, {}
    for path in sorted((release/'deps').glob('hl_i3925_b2_bin-*.rcgu.o.rcgu.o')):
        obj = path.read_bytes()
        if not obj.startswith(b'\x7fELF') or not any(k in obj for k in (b'hl_i3925_b2_base..vault', b'dying_next17h')):
            continue
        for name, code, slots in v.object_relocated_functions(obj):
            if 'dying_next17h' in name:
                walks[name] = (code, slots)
            n = len(code)
            if not any(part in name and length == n for _, length, part in
                       [*base['CONTROLS'], (OUTPUT, 363, base['DROP_SYM'])]):
                continue
            assert n not in result
            s, = tab.get_symbol_by_name(name)
            a = s['st_value']
            assert s['st_size'] == n == fdes[a]['end']-a
            assert v.bp.compare(code, read(mem, a, n), slots)['relocation_qualified']
            result[n] = (name, code, slots, fdes[a])
            if n == 363:
                off, labels = base['jump_table_labels'](obj, name)
                assert len(labels) == 24 and all(0 <= x < n for x in labels)
                assert base['target_jump_table'](mem, a, rel32(mem, a+off)+4) == labels

    assert set(result) == {363, 367, 1253}
    # Use the linked BTreeMap destructor to identify which dying_next is the child walk.
    slots = result[367][2]
    names = [r['symbol'] for r in slots if 'dying_next' in r['symbol'] or '4drop17' in r['symbol']]
    assert len(names) == 3
    addr = {s: one(x['st_value'] for x in tab.get_symbol_by_name(s)) for s in names}
    drop = one(s for s in names if '4drop17' in s)
    child = one(s for s in names if addr[s] == one(calls(mem, fdes, addr[drop])))
    follower = one(set(names)-{child, drop})
    assert all('dying_next' in s for s in [child, follower])
    roles = {drop: 'drop', child: 'child', follower: 'follower'}
    for s, a in addr.items():
        assert a in fdes
        slot, = [r for r in slots if r['symbol'] == s]
        assert rel32(mem, result[367][3]['start']+slot['offset'])+4 == a
    pers, = tab.get_symbol_by_name('rust_eh_personality')
    assert relatives(mem)[rel32(mem, result[367][3]['cie']+19)] == pers['st_value']
    helpers = {roles[s]: fdes[a] for s, a in addr.items()}
    return mem, result, labels, roles, helpers, walks[child]


def calls(data, fdes, a):
    ins = list(CS.disasm(read(data, a, fdes[a]['end']-a), a))
    assert ins[-1].address+ins[-1].size == fdes[a]['end']
    return [i.operands[0].imm for i in ins if i.mnemonic == 'call' and i.operands[0].type == capstone.CS_OP_IMM]


def tables(data, labels, start):
    # At table T, word i must equal start + label[i] - T.
    ro = section(data, '.rodata')
    raw, base_va = ro.data(), ro['sh_addr']
    assert base_va % 4 == 0
    candidates = []
    for i, (x,) in enumerate(struct.iter_unpack('<i', raw[:len(raw)//4*4])):
        t = base_va+4*i
        if t+x == start+labels[0] and raw[4*i:4*i+96] == struct.pack('<24i', *(start+y-t for y in labels)):
            candidates.append(t)
    return candidates


def predict(data, fdes, labels):
    follower = json.loads((FOLLOWERS/'records.json').read_bytes())
    assert follower['target_sha256'] == v.TARGET_SHA256
    a = follower['start']
    assert a == 0x3dd3680 and fdes[a]['end'] == follower['end']
    assert v.sha(read(data, a, follower['end']-a)) == follower['target_body_sha256']
    dest = {}
    for name, part, count in [('follower', 'dying_next', 5), ('free', '_rjem_sdallocx', 1),
                              ('resume', '_Unwind_Resume', 2), ('panic', 'panic_in_cleanup', 3)]:
        fields = [r for r in follower['relocations'] if part in r['symbol']]
        assert len(fields) == count and all(r['addend'] == -4 for r in fields)
        dest[name] = one(rel32(data, a+r['offset'])+4 for r in fields)
    assert fdes[EXPIRY]['end'] == EXPIRY+804
    edges = calls(data, fdes, EXPIRY)
    for name, n, count in [('child', 938, 3), ('drop', 139, 1)]:
        d = one(x for x in edges if x in fdes and fdes[x]['end']-x == n)
        assert edges.count(d) == count
        dest[name] = d
    assert dest['child'] != dest['follower'] and fdes[dest['follower']]['end'] == dest['follower']+938
    assert calls(data, fdes, dest['drop']) == [dest['child']]
    dest['table'] = one(tables(data, labels, OUTPUT))
    dest['personality_slot'] = rel32(data, fdes[a]['cie']+19)
    rel = relatives(data)
    for k in ('free', 'panic', 'personality_slot'):
        dest[k+'_function'] = rel[dest[k]]
        assert rel[dest[k]] in fdes
    return dest


def place(code, slots, start, dest):
    out = bytearray(code)
    for r in slots:
        i = r['offset']
        assert r['width'] == 4 and r['addend'] == -4 and out[i:i+4] == bytes(4)
        struct.pack_into('<i', out, i, dest[r['role']]+r['addend']-start-i)
    return bytes(out)


def unwind(mem, src, target, dst, dest):
    cie = bytearray(frame(mem, src, 'cie'))
    fde = bytearray(frame(mem, src, 'fde'))
    struct.pack_into('<Ii', fde, 4, dst['fde']+4-dst['cie'], dst['start']-dst['fde']-8)
    lsda = b''
    if src['lsda'] is None:
        assert dst['lsda'] is None
    else:
        assert cie[18] == 0x9b and fde[16] == 4
        struct.pack_into('<i', cie, 19, dest['personality_slot']-dst['cie']-19)
        struct.pack_into('<i', fde, 17, dst['lsda']-dst['fde']-17)
        # LPStart omitted, indirect type table, ULEB call sites, terminal -1 filter.
        header = read(mem, src['lsda'], 5)
        assert header == bytes.fromhex('ff9b1d0117')
        lsda = read(mem, src['lsda'], 3+header[2]+1)
        assert lsda[5+header[4]:] == bytes.fromhex('7f00000000')
        assert lsda == read(target, dst['lsda'], len(lsda))
    assert cie == frame(target, dst, 'cie') and fde == frame(target, dst, 'fde')
    return dict(cie=cie.hex(), fde=fde.hex(), lsda=lsda.hex())


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', type=Path, nargs=2)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    assert len({p.resolve() for p in args.dirs}) == 2
    first = build(args.dirs[0])
    assert first == build(args.dirs[1])
    mem, result, labels, roles, helpers, walk = first
    target = v.load_target()
    fdes = extents(target)
    print(v.TARGET_SHA256, 'two equal builds', v.sha(mem))
    regrows = {w['start']: w for w in reg.load()['windows'] if w['target'] == 'node115'}
    text = section(target, '.text')
    blank = bytearray(target)
    bodies = {}
    for packet, n, starts in [(VAULT, 367, COPIES), (DEPOSIT, 363, (OUTPUT,))]:
        name, body, slots, src = result[n]
        assert (packet/'bodies.bin').read_bytes() == body
        doc = json.loads((packet/'records.json').read_bytes())
        assert doc['target_sha256'] == v.TARGET_SHA256
        assert [w['start'] for w in doc['records']] == list(starts)
        hits = v.masked_hits(target, body, slots)
        assert hits == sorted([*starts, *(base['OTHER_COPIES'] if n == 363 else [])])
        print(n, 'masked occurrences', *map(hex, hits))
        for a, w in zip(starts, doc['records']):
            assert fdes[a]['end'] == w['end'] == a+n
            assert w['relocations'] == slots and w['symbol'] == name
            off = text['sh_offset']+a-text['sh_addr']
            assert target[off:off+n] == read(target, a, n)
            blank[off:off+n] = bytes(n)
            bodies[a] = (packet, w)
    dest = predict(bytes(blank), fdes, labels)
    assert dest == predict(target, fdes, labels)
    print('All six bodies blanked, unchanged predictions', {k: hex(d) for k, d in dest.items()})
    assert not tables(target, labels[:-1]+[labels[-1]+1], OUTPUT)
    print('24 labels', labels, 'wrong final label rejected')
    # Check the underlying sources, not just the registry's digest assertions.
    dependencies = {}
    for k in ('child', 'follower', 'drop', 'free_function', 'panic_function', 'personality_slot_function'):
        a = dest[k]
        w = regrows[a]
        assert w['dependency'] and not w.get('relocations') and w['end'] == fdes[a]['end']
        n = w['end']-a
        s = w['source']
        p = s.get('offset', 0)
        raw = Path(s['path']).read_bytes()[p:p+n]
        assert raw == read(target, a, n) and v.sha(raw) == s['body_sha256'] == w['target_body_sha256']
        dependencies[k] = dict(start=a, length=n, sha256=v.sha(raw), id=w['id'])
        print(k, hex(a), n, 'registered raw equal', w['id'])
    assert 'rust_eh_personality' in regrows[dest['personality_slot_function']]['label']
    # The independently linked 139 B child drop has a single direct call.
    local = helpers['drop']['start']
    link = bytearray(read(mem, local, 139))
    assert link[118] == 0xe8 and rel32(mem, local+119)+4 == helpers['child']['start']
    struct.pack_into('<i', link, 119, dest['child']-dest['drop']-123)
    assert link == read(target, dest['drop'], 139)
    unwind(mem, helpers['drop'], target, fdes[dest['drop']], dest)
    print('Same-build child drop equal after moving call. Local iterator sizes',
          {k: row['end']-row['start'] for k, row in helpers.items() if k != 'drop'})
    child_code, child_slots = walk
    assert len(child_code) == 938
    child_diff = [i for i, (x, y) in enumerate(zip(child_code, read(target, dest['child'], 938)))
                  if x != y and i not in v.mask_of(child_slots)]
    assert child_diff
    print('Local child walk mismatches outside own relocation fields', len(child_diff),
          'first offsets', child_diff[:8])
    _, ctor, refs, src = result[1253]
    assert v.bp.compare(ctor, read(target, CTOR, 1253), refs)['relocation_qualified']
    assert fdes[CTOR]['end'] == CTOR+1253
    assert calls(target, fdes, CTOR) == [COPIES[-1], OUTPUT, COPIES[-1], dest['resume']]
    control = unwind(mem, src, target, fdes[CTOR], dest)
    print('Vault::new', hex(CTOR), '1253 B normalized, direct calls and unwind checked')
    updates, records, blob = [], [], b''
    for a, (packet, w) in bodies.items():
        n = w['size']
        name, body, slots, src = result[n]
        def role(s):
            if s == '_rjem_sdallocx':
                return 'free'
            if s == '_Unwind_Resume':
                return 'resume'
            if 'panic_in_cleanup' in s:
                return 'panic'
            if s.startswith('.rodata.') and n == 363:
                return 'table'
            return roles[s]
        fields = [dict(r, role=role(r['symbol'])) for r in slots]
        code = place(body, fields, a, dest)
        raw = read(target, a, n)
        assert code == raw and v.sha(code) == w['target_body_sha256']
        assert v.masked_hits(target, code, []) == [a]
        assert code != read(target, a+1, n) and code != raw[:-1]
        assert all(r['kind'] == {'table': 2, 'free': 9, 'panic': 9}.get(r['role'], 4) for r in fields)
        assert all(code != raw[:i]+bytes([raw[i]^1])+raw[i+1:] for i in range(n))
        for r in fields:
            wrong = [dict(field, role='wrong') if field is r else field for field in fields]
            assert place(body, wrong, a, dict(dest, wrong=dest[r['role']]+1)) != raw
        if n == 367:
            assert place(body, fields, a, dict(dest, child=dest['follower'], follower=dest['child'])) != raw
        saved = unwind(mem, src, target, fdes[a], dest)
        old = regrows[a]
        if old.get('placement_evidence') == str(HERE/'records.json'):
            old = old['prior_candidate']
        assert old['id'] == w['id'] and old['component'] == 'vaults' and old['end'] == a+n
        assert old['source']['path'] == str(packet/'bodies.bin') and old['source']['body_sha256'] == v.sha(body)
        assert old['target_body_sha256'] == v.sha(code) and old['relocations']
        new = dict(old, prior_candidate=old, placement_evidence=str(HERE/'records.json'),
                   boundary_basis='Full #115 FDE, two ThinLTO rebuilds, held-out destinations, checked CIE/FDE and exception data (RE-010 #3925)',
                   source=dict(path=str(HERE/'placed.bin'), encoding='binary', offset=len(blob),
                               length=n, body_sha256=v.sha(code)))
        del new['relocations']
        updates.append(new)
        blob += code
        before = sum(x == y for x, y in zip(body, raw))
        print(hex(a), hex(a+n), 'raw', before, '->', n, len(fields), 'fields',
              'FDE', hex(fdes[a]['fde']), 'LSDA', len(saved['lsda'])//2, 'B')
        records.append(dict(start=a, end=a+n, symbol=name, fields=fields, before=before, after=n,
                            source_sha256=v.sha(body), placed_sha256=v.sha(code), frame=fdes[a], unwind=saved))
    assert len(blob) == 2198 and sum(len(w['fields']) for w in records) == 49
    print('49 fields, 2198 byte flips, wrong roles, shifts and truncations checked')
    doc = dict(target_sha256=v.TARGET_SHA256, predictions=dest, labels=labels,
               dependencies=dependencies, constructor_unwind=control, records=records)
    files = {'placed.bin': blob, 'records.json': (json.dumps(doc, indent=1, sort_keys=True)+'\n').encode()}
    for key, value in files.items():
        if args.write:
            (HERE/key).write_bytes(value)
        assert (HERE/key).read_bytes() == value
    if args.register:
        reg.replace_windows(updates, evidence={str(HERE/k): v.sha(b) for k, b in files.items()})


if __name__ == '__main__':
    main()
