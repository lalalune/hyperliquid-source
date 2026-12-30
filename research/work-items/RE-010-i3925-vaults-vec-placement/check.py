"""RE-010 #3925. Link the Vault Vec writers and three nested field families."""
import argparse
import json
import struct
import sys
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-010-i3925-vaults-records'))
from check import extents, frame, reg, v

PACKET = str(HERE.relative_to(v.ROOT))
PARENTS = [0x28b9990, 0x44a6a20, 0x4d7e5d0]
FIELDS = (391, 400, 500)
CALLERS = [(0x2216070, 0x221657b), (0x4180260, 0x418076b), (0x52d78b0, 0x52d7e03)]


def build(out, length):
    release = out / 'x86_64-unknown-linux-gnu/release'
    funcs = {}
    for p in sorted((release/'deps').glob(v.BIN_NAME + '-*.rcgu.o')):
        if p.name.endswith('.rcgu.o.rcgu.o'):
            continue
        obj = p.read_bytes()
        if obj.startswith(b'\x7fELF'):
            for name, body, slots in v.object_relocated_functions(obj):
                funcs[name] = (body, slots)
    name, = [s for s, (b, _) in funcs.items() if v.SYMBOL_PART in s and len(b) == length]
    parent, slots = funcs[name]
    helpers = {r['symbol']: funcs[r['symbol'].removeprefix('.text.')] for r in slots if r['kind'] == 4}
    names = {len(b): s for s, (b, _) in helpers.items()}
    assert len(names) == len(helpers) == 10
    names[length] = name
    elf = release / v.BIN_NAME
    data = elf.read_bytes()
    fdes = extents(data)
    unwind = {}
    with elf.open('rb') as stream:
        tab = ELFFile(stream).get_section_by_name('.symtab')
        for n in (*FIELDS, length):
            s = names[n].removeprefix('.text.')
            sym, = tab.get_symbol_by_name(s)
            a = sym['st_value']
            row = fdes[a]
            assert sym['st_size'] == row['end']-a == n and row['lsda'] is None
            body, rs = funcs[s]
            assert v.bp.compare(body, v.va_bytes(data, a, n), rs)['relocation_qualified']
            unwind[n] = row, frame(data, row, 'cie'), frame(data, row, 'fde')
        for r in slots:
            if r['kind'] == 2 and not r['rodata_bytes']:
                sym, = tab.get_symbol_by_name(r['symbol'])
                assert sym['st_size'] == 4
                r['rodata_bytes'] = v.va_bytes(data, sym['st_value'], 4).hex()
    return name, parent, slots, helpers, unwind


def nearest(options, anchor):
    ranked = sorted((abs(a-anchor), a) for a in options)
    assert len(ranked) == 1 or ranked[0][0] < ranked[1][0]
    return ranked[0][1]


def predict(data, fdes, parent, helpers, slots):
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    sizes = {a: r['end']-a for a, r in fdes.items()}

    def decode(a):
        assert a not in PARENTS
        ins = list(cs.disasm(v.va_bytes(data, a, sizes[a]), a))
        assert ins[-1].address + ins[-1].size == a + sizes[a]
        return ins

    def calls(a):
        return [(i.address, i.operands[0].imm) for i in decode(a)
                if i.mnemonic == 'call' and i.operands[0].type == capstone.CS_OP_IMM]

    def unique(a, lengths):
        hit, = {d for _, d in calls(a) if sizes.get(d) in lengths}
        return hit

    borrowed, = [a for a in sizes if abs(a-parent) < 8192 and sizes[a] in (808, 816, 828)]
    state, = [a for a in sizes if abs(a-parent) < 8192 and sizes[a] in (1087, 1095)]
    string = unique(state, (532, 650))
    reserve = unique(state, (142,))
    time = unique(state, (172, 337))
    addr = unique(borrowed, (114,))
    literals = {}
    for r in slots:
        if r['kind'] != 2:
            continue
        key = bytes.fromhex(r['rodata_bytes'])
        refs = [(i.address, i.address+i.size+i.disp) for i in decode(borrowed)
                if i.mnemonic == 'lea' and 'rip' in i.op_str]
        site, = [(s,d) for s,d in refs if v.va_bytes(data, d, len(key)) == key
                 and (key != b'leader' or v.va_bytes(data, d+len(key), 11) == b'user_states')]
        literals[key.decode()] = site
    places = {532: string, 142: reserve, 183 if sizes[time] == 172 else 337: time}
    hits = {}
    for body, rs in helpers.values():
        n = len(body)
        if n in places:
            continue
        options = v.masked_hits(data, body, rs)
        assert all(sizes.get(a) == n for a in options)
        hits[n] = options
        if n == 114:
            places[n] = nearest([a for a in options if string in dict(calls(a)).values()], addr)
        elif n != 152:
            assert len(options) == 3 and n in (*FIELDS, 415, 1882)
            places[n] = nearest(options, parent)
    places[152] = nearest(hits[152], places[415])
    assert len(places) == 10
    assert string in dict(calls(places[152])).values()
    assert reserve in dict(calls(places[152])).values()
    witnesses = dict(borrowed=borrowed, borrowed_calls=calls(borrowed), literals=literals,
                     state=state, state_calls=calls(state), options=hits, selected=places)
    return places, literals, witnesses


def measure(data, fdes, a, body, slots, dests, frames):
    n = len(body)
    row = fdes[a]
    assert row['end'] == a+n and row['lsda'] is None
    built, cie, fde = frames
    assert cie == frame(data, row, 'cie')
    moved = bytearray(fde)
    struct.pack_into('<Ii', moved, 4, row['fde']+4-row['cie'], a-row['fde']-8)
    assert moved == frame(data, row, 'fde'), (hex(a), moved.hex(), frame(data, row, 'fde').hex())
    unwind = dict(source=built, target=row, cie=cie.hex(), source_fde=fde.hex(), placed=moved.hex())
    linked = bytearray(body)
    for r, dst in zip(slots, dests, strict=True):
        pos = r['offset']
        assert r['width'] == 4 and r['addend'] == -4 and body[pos:pos+4] == bytes(4)
        assert r['kind'] == 2 or (r['kind'] == 4 and body[pos-1] == 0xe8)
        struct.pack_into('<i', linked, pos, dst + r['addend'] - a - pos)
    code = bytes(linked)
    target = v.va_bytes(data, a, n)
    assert code == target and v.masked_hits(data, code, []) == [a]
    before, actual, strings, neg = v.check(data, a, body, slots)
    assert actual == dests and strings == sum(r['kind'] == 2 for r in slots)
    count = n - 4*len(slots)
    assert neg == dict(bit_flip_sites=count, bit_flips_rejected=count,
                       reloc_shifts_rejected=len(slots), truncation_rejected=1)
    for r, dst in zip(slots, dests):
        wrong = bytearray(code)
        pos = r['offset']
        struct.pack_into('<i', wrong, pos, dst+1+r['addend']-a-pos)
        assert wrong != target
    neg['wrong_destinations'] = len(slots)
    print(hex(a), 'before', before['raw_equal_bytes'], 'outside', count, 'slots', len(slots),
          'literal', strings, 'after', n, 'CIE/FDE', len(cie), len(fde), v.sha(code))
    return code, dict(start=a, end=a+n, before=before, after=v.bp.compare(code,target,[]),
                      slots=slots, destinations=dests, object_sha256=v.sha(body), sha256=v.sha(code),
                      negative_controls=neg, unwind=unwind)


def evaluate(data, fdes, parent, result, prediction):
    name, body, slots, helpers, frames = result
    places, literals, witnesses = prediction
    caller, site = CALLERS[PARENTS.index(parent)]
    assert caller <= site < fdes[caller]['end']-4
    assert v.va_bytes(data, site, 5) == b'\xe8'+struct.pack('<i', parent-site-5)
    witnesses = dict(witnesses, caller=fdes[caller], call_site=site)
    key = b'leader_commission'
    commission = literals['is_closed'][1] - len(key)
    assert commission == literals['leader'][1] + len(b'leaderuser_states')
    assert v.va_bytes(data, commission, len(key)) == key
    dests = [places[len(helpers[r['symbol']][0])] if r['kind'] == 4
             else literals[bytes.fromhex(r['rodata_bytes']).decode()][1] for r in slots]
    code, rec = measure(data, fdes, parent, body, slots, dests, frames[len(body)])
    rec.update(witnesses=witnesses, symbol=name, callees={})
    yield code, rec
    for sym, (helper, rs) in helpers.items():
        size = len(helper)
        a = places[size]
        target = v.va_bytes(data, a, fdes[a]['end']-a)
        diffs = None
        if size == len(target):
            mask = v.mask_of(rs)
            diffs = [i for i,(x,y) in enumerate(zip(helper,target)) if x != y and i not in mask]
        rec['callees'][hex(a)] = dict(symbol=sym, size=size, target_size=len(target),
                                      object_sha256=v.sha(helper), target_sha256=v.sha(target),
                                      mask_offsets=[r['offset'] for r in rs], unmasked_diffs=diffs)
        if size not in FIELDS:
            continue
        targets = []
        for r in rs:
            if r['kind'] == 2:
                assert bytes.fromhex(r['rodata_bytes']) == key
                targets.append(commission)
            else:
                assert 'do_reserve_and_handle' in r['symbol']
                targets.append(places[142])
        placed, field = measure(data, fdes, a, helper, rs, targets, frames[size])
        field.update(parent=parent, symbol=sym)
        yield placed, field
    print('helper residuals', [(a,h['size'],h['target_size'],h['unmasked_diffs'])
                               for a,h in rec['callees'].items() if h['unmasked_diffs'] != []])


def cross_check(data, rows):
    # Recompare the four unresolved direct callees using existing dependency builds.
    gaps = {int(a,16) for row in rows for a,h in row.get('callees',{}).items()
            if h['unmasked_diffs'] != []}
    linked = HERE.parent/'RE-002-node115-rmp-encode-link'/'linked-code.bin'
    strings = {0x25e8bf0:(7548,650), 0x41c6610:(24837,532), 0x57cf5d0:(29872,650)}
    assert gaps == set(strings) | {0x226cf70}
    blob = linked.read_bytes()
    for a,(pos,n) in strings.items():
        body = blob[pos:pos+n]
        assert body == v.va_bytes(data, a, n)
        print('external rmp', hex(a), pos, n, v.sha(body))
    dex = HERE.parent/'RE-007-node115-dex-registry-identity-batch-5'
    row = json.loads((dex/'records.json').read_text(encoding="utf-8"))['records'][14]
    assert row['start'] == 0x226cf70 and row['end']-row['start'] == 172
    pos = row['source_offset']
    code = (dex/'bodies.bin').read_bytes()[pos:pos+172]
    assert v.sha(code) == row['source_body_sha256']
    target = v.va_bytes(data, row['start'], 172)
    cmp = v.bp.compare(code, target, row['relocations'])
    assert cmp['relocation_qualified'] and cmp['raw_equal_bytes'] == 162
    for r in row['relocations']:
        dst = struct.unpack_from('<i', target, r['offset'])[0]+row['start']+r['offset']+4
        assert dst == int(r['destination'],16)
    print('external serialize_newtype_struct', row['va'], pos, '162/172 raw, 160/160 outside slots', v.sha(code))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('dirs', nargs=4, type=Path)
    ap.add_argument('--write', action='store_true')
    ap.add_argument('--register', action='store_true')
    args = ap.parse_args()
    data = v.load_target()
    fdes = extents(data)
    print(v.TARGET_SHA256)
    bodies, rows = b'', []
    predictions = []
    for n, pair, starts in [(1169,args.dirs[:2],PARENTS[:1]), (1165,args.dirs[2:],PARENTS[1:])]:
        result = build(pair[0], n)
        assert pair[0].resolve() != pair[1].resolve() and result == build(pair[1], n)
        assert v.masked_hits(data, result[1], result[2]) == starts
        for parent in starts:
            predictions.append((parent, result[3], result[2], predict(data, fdes, parent, result[3], result[2])))
            for code, row in evaluate(data, fdes, parent, result, predictions[-1][-1]):
                row['offset'] = len(bodies)
                rows.append(row)
                bodies += code
    assert len(set(r['start'] for r in rows)) == len(rows) == 12
    # All measured displacement fields are unavailable to this second prediction.
    blind = bytearray(data)
    text = v.TextView(data)
    base = data.index(text.blob) - text.va
    for row in rows:
        for slot in row['slots']:
            pos = base + row['start'] + slot['offset']
            assert blind[pos:pos+4] != bytes(4)
            blind[pos:pos+4] = bytes(4)
    for parent, helpers, slots, expected in predictions:
        assert predict(blind, fdes, parent, helpers, slots) == expected
    print('Predictions unchanged with all measured displacement fields zeroed')
    print('two builds each, windows', len(rows), 'bytes', len(bodies),
          'slots', sum(len(r['slots']) for r in rows))
    cross_check(data, rows)
    doc = dict(target_sha256=v.TARGET_SHA256, records=rows)
    files = {'bodies.bin': bodies, 'records.json': (json.dumps(doc,indent=1)+'\n').encode()}
    for name, content in files.items():
        if args.write:
            (HERE/name).write_bytes(content)
        assert (HERE/name).read_bytes() == content
    upgrades = []
    windows = reg.vreg.load()['windows']
    for r in rows:
        w, = [w for w in windows if w['target'] == 'node115' and w['start'] == r['start']]
        if w['evidence'] == PACKET+'/records.json':
            w = w['prior_candidate']
        assert w['component'] == 'vaults' and w['end'] == r['end']
        assert w['target_body_sha256'] == r['sha256'] and w['source']['body_sha256'] == r['object_sha256']
        new = dict(w, prior_candidate=w, evidence=PACKET+'/records.json',
                   boundary_basis='Complete node #115 .text FDE, Rust ThinLTO and disjoint placement witnesses, CIE and adjusted FDE equal',
                   source=dict(path=PACKET+'/bodies.bin', encoding='binary', offset=r['offset'], body_sha256=r['sha256']))
        del new['relocations']
        upgrades.append(new)
    if args.register:
        reg.vreg.replace_windows(upgrades, evidence={PACKET+'/'+k:v.sha(b) for k,b in files.items()})


if __name__ == '__main__':
    main()
