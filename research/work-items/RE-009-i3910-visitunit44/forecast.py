"""Place five typed callers with all five FDEs absent from the input."""
from bisect import bisect_right
from collections import defaultdict
import json
import re
import struct
import sys

from blind import HERE, SITES, TARGET, WITHHOLD, body, digest, disp, load_image, need, relative, section, shape
from object import encode
from wire import Masked, wire

ROLES = {0x35c31a0: ('amounts', 'parent'), 0x430a160: ('amounts', 'reserve'),
         0x44e7560: ('risk', 'limits'), 0x44f3030: ('risk', 'backstop'),
         0x46f5490: ('amounts', 'usdc_ntl')}


def one(seq, why):
    items = list(seq)
    need(len(items) == 1, why)
    return items[0]


def census(image):
    rel = relative(image)
    valid = set(image.fdes).union(WITHHOLD)
    s = image.secs['.data.rel.ro']
    vt = {}
    for at, visitor in rel.items():
        p = at-24
        if not (s['address'] <= p <= s['address']+s['size']-40 and
                visitor in valid and rel.get(at+8) in valid):
            continue
        k = image._offset('.data.rel.ro', p)
        x, n, z, y, w = struct.unpack_from('<5Q', image.data, k)
        if x or y or w or z not in (1, 2, 4, 8, 16, 32, 64) or n >= 65536 or n % z:
            continue
        if (p in rel and rel[p] not in valid) or p+8 in rel or p+16 in rel:
            continue
        if visitor != rel[at+8] and rel.get(p, 0) not in (visitor, rel[at+8]):
            vt[p] = (n, z, rel.get(p, 0), visitor, rel[at+8])
    raw = section(image, '.text')
    base, starts = image.secs['.text']['address'], sorted(valid)
    refs = defaultdict(list)
    for m in re.finditer(rb'[\x48-\x4f]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]', raw):
        if m.end()+4 > len(raw):
            continue
        t = disp(raw, base, m.end())
        if t in vt:
            pc = base+m.start()
            a = starts[bisect_right(starts, pc)-1]
            if a in image.fdes and pc+7 <= image.fdes[a]['end']:
                refs[t].append((a, pc-a))
    return vt, dict(refs)


def place(a, row, assignments):
    code = bytearray.fromhex(row['body'])
    for f in row['fields']:
        pos = f['offset']
        need(f['kind'] in (2, 4) and f['addend'] == -4 and code[pos:pos+4] == bytes(4),
             'nonempty relocation')
        struct.pack_into('<i', code, pos, assignments[f['role']] + f['addend'] - (a+pos))
    return bytes(code)


def helpers(image, objects):
    result = {}
    for family in ('amounts', 'risk'):
        for name, g in objects[family]['groups'].items():
            matches = [a for a, f in image.fdes.items() if f['end']-a == g['size'] and
                       shape(body(image, a), g['offsets']) == g['sha256']]
            p = one(matches, 'ambiguous group')
            need(result.setdefault(name, p) == p, 'group drift')
    return result


def solve(v, compiler, vt, refs):
    groups = helpers(v.elf, compiler)
    witnesses, checks = [], []
    selected = set()
    orphan = {p for p in vt if p not in refs}

    def lea(a, off):
        t = v.lea(a, off)
        need(t in vt and (a, off) in refs.get(t, []), 'missing disjoint LEA')
        witnesses.append([hex(a), off, hex(t), hex(vt[t][3])])
        selected.add(t)
        return t

    def child(a, off):
        return vt[lea(a, off)][3]

    def table(t, width, align=8):
        need(vt[t][:3] == (width, align, 0), 'table layout')
        selected.add(t)
        return vt[t][3]

    def adjacent(a, b):
        need(a+40 == b and a in vt and b in vt, 'adjacent descriptor')

    def path(a, offsets):
        for off in offsets:
            a = child(a, off)
        return a

    def typed(family, role, a):
        row = compiler[family]['callers'][role]
        raw = body(v.elf, a)
        need(shape(raw, [f['offset'] for f in row['fields']]) == digest(bytes.fromhex(row['body'])),
             'typed sibling body')
        values = {}
        for f in row['fields']:
            p = f['offset']
            if f['kind'] == 2:
                val = lea(a, p-3)
            else:
                val = groups[f['role']]
                v.edge(a, a+p-1, val)
            values[f['role']] = val
        need(place(a, row, values) == raw, 'sibling placement')
        checks.append(dict(start=hex(a), role=role, raw=digest(raw), bytes=len(raw),
                           assignments={k: hex(x) for k, x in values.items()}))
        return values

    # Root slot LEAs in the two disjoint launcher instances. The compact
    # and Rayon paths select distinct tables with common first methods.
    expected = [0x3d2a000, 0x44e7090, 0x1419900, 0x35c31a0, 0x430a330, 0x44e7560, 0x44f3030]
    for root, shift in ((0x2b7f5b0, 0), (0x54423c0, 3)):
        offsets = [12] + [off+shift for off in (203, 323, 745, 994, 1167, 1409)]
        need([child(root, o) for o in offsets] == expected, 'root receiver')
    float_method = expected[2]
    v.edge(0x430a330, 0x430a330, 0x3c69bc0, 'jmp')
    need(child(0x3c69bc0, 437) == 0x430a160, 'map value')
    spot_key = lea(0x3c69bc0, 430)
    need(child(0x3d2a000, 78) == 0x3d24e80 and child(0x3d2a000, 192) == 0x37146b0, 'Locus peers')

    # The PVS reader and BolePool.mbs have the same UsdcNtl payload.
    # A second visible caller uses the same receiver. Check both sides
    # of the data gap left by the omitted PVS caller.
    v.check(0x37146b0, 0x37146b0+510, 'lea rax, [rdi + 0x140]')
    v.check(0x37146b0, 0x37146b0+195, 'lea rcx, [rdi + 0x128]')
    pvs = lea(0x37146b0, 525)
    need(pvs == lea(0x3714480, 16) and table(pvs, 8) == 0x46f5490, 'repeated UsdcNtl')
    adjacent(lea(0x35c3050, 152), pvs)
    adjacent(pvs, lea(0x35c3f90, 33))
    need(child(0x3d24e80, 208) == vt[pvs][3], 'second currency pair')
    # These two words precede the visible Ema target in the only orphan
    # run of widths 8,8,48. The map key separately identifies Spot.
    spot = one((p for p in orphan if all(p+40*k in orphan and vt[p+40*k][:3] == (n, 8, 0)
               for k, n in enumerate((8, 8, 48)))), 'reserve order')
    ntl, ema = spot+40, spot+80
    adjacent(lea(0x430a090, 12), spot)
    adjacent(ema, lea(0x430a220, 12))
    need(vt[spot] == vt[spot_key] and table(spot, 8) != table(ntl, 8), 'spot key methods')
    for fn, method in zip(vt[spot][3:], (0x14199b0, 0x14196d0)):
        (i,) = v.instructions(fn).values()
        need(i.mnemonic == 'jmp' and v.ptr(i.address+i.size+i.disp) == method, 'Spot thunk')
    ema_fn = table(ema, 48)
    need(ema_fn == 0x3d2afa0 and child(ema_fn, 15) == float_method, 'EMA float')
    amount_float = lea(0x430a090, 33)
    need(table(amount_float, 8) == float_method, 'preceding f64')
    # In the currency matrix, retain symbol identity across rows and
    # columns of the same compiler object. Do not sort the marker tables.
    plain_fn = table(ntl, 8)
    need(plain_fn == child(0x3d292f0, 36), 'unsigned sibling')
    signed_fn = child(0x3d292f0, 57)
    usdc_signed_fn = child(0x37146b0, 210)
    need(usdc_signed_fn == child(0x3d24e80, 178), 'signed currency association')
    plain = typed('amounts', 'ntl', plain_fn)
    signed = typed('amounts', 'ntli', signed_fn)
    currency = typed('amounts', 'usdc_ntli', usdc_signed_fn)
    need(plain['plain_tag'] == signed['plain_tag'] and currency['signed'] == signed['signed'] and
         currency['usdc_tag'] != plain['plain_tag'] and plain['unsigned'] != signed['signed'],
         'currency matrix')
    unsigned, usdc_tag = plain['unsigned'], currency['usdc_tag']
    need(vt[usdc_tag] == vt[plain['plain_tag']] and vt[unsigned] == vt[signed['signed']],
         'same methods at distinct descriptors')
    # The other complete pair is a cross-check. Its lower wrapper also
    # appears next to the missing currency visitor in a third receiver.
    need(child(0x391b7f0, 120) == 0x46f5490, 'exterior currency user')
    other_currency = child(0x391b7f0, 99)
    need(typed('amounts', 'usdc_ntl', other_currency) == dict(unsigned=unsigned, usdc_tag=usdc_tag,
                                                              group2=groups['group2']),
         'other unsigned currency')
    next_wrapper = min(a for a in v.elf.fdes if a > other_currency)
    need(typed('amounts', 'ntl', next_wrapper) == plain, 'other plain unit')
    # Equal-sized visitors with an ascending order of marker addresses
    # are a counterexample to ordering by caller address alone.
    first, second = 0x3f7a840, 0x3f7a8b0
    for alias in (first, second):
        need(shape(body(v.elf, alias), [15, 36, 92]) ==
             digest(bytes.fromhex(compiler['amounts']['callers']['ntl']['body'])),
             'paired caller shape')
        v.edge(alias, alias+91, groups['group2'])
    need(child(first, 12) == child(second, 12) == 0x141b3c0 and
         lea(first, 33) < lea(second, 33) and vt[lea(first, 33)] == vt[lea(second, 33)] and
         vt[lea(first, 33)][:3] == vt[usdc_tag][:3] == (0, 1, 0) and
         other_currency < next_wrapper and usdc_tag > plain['plain_tag'],
         'marker ordering counterexample')
    # Distinct u64 and usize in adjacent named Bridge2 and Hip3State
    # callers despite identical dispatch pointers.
    bridge = 0x44e7090
    v.check(bridge, bridge+344, 'lea rax, [rdi + 0x1d0]')
    u64 = lea(bridge, 359)
    nonzero = one((p for p in orphan if vt[p] == (8, 8, 0, 0x141b3c0, 0x141b3b0)), 'nonzero')
    adjacent(lea(bridge, 412), nonzero)
    adjacent(nonzero, lea(0x3b84b90, 53))
    hip = 0x44e7700
    need(child(hip, 260) == 0x44e7560, 'Hip3 limits')
    state = typed('risk', 'state', child(hip, 312))
    count = state['count']
    need(lea(hip, 169) == count == lea(hip, 439) and vt[count] == vt[u64] and count != u64,
         'named scalar aliases')
    # Two disjoint branches of this same parent corroborate reuse at
    # the following table and in the float users surrounding HIL.
    adapter = path(hip, [286, 136])
    v.edge(adapter, adapter, 0x3c62b30, 'jmp')
    next_fn = child(0x3c62b30, 426)
    need(next_fn == 0x44f3140 and lea(next_fn, 759) == count, 'next counter')
    mode = one((p for p in orphan if vt[p][:3] == (1, 1, 0) and p+40 in orphan and
                vt[p+40][:3] == (16, 8, 0)), 'backstop prefix')
    option = mode+40
    adjacent(option, lea(next_fn, 728))
    float_user = path(hip, [399, 257, 12])
    risk_float = lea(float_user, 12)
    need(table(risk_float, 8) == float_method and risk_float == lea(0x44e78e0, 12) ==
         lea(0x44e8d30, 63), 'Hip3 float family')
    # Explicit alias census over exterior RIP LEAs between named flanks.
    local = {t: [(hex(a), off) for a, off in users if bridge <= a <= next_fn]
             for t, users in refs.items() if vt[t][3] in (float_method, vt[count][3])}
    local = {hex(t): rows for t, rows in local.items() if rows}
    need(set(local) == set(map(hex, (count, u64, risk_float))), 'local scalar census')
    bindings = dict(
        amounts=dict(usdc_ntl=pvs, spot=spot, ntl=ntl, ema=ema, float=amount_float,
                     unsigned=unsigned, usdc_tag=usdc_tag),
        risk=dict(unsigned=u64, count=count, nonzero=nonzero, float=risk_float, mode=mode, option=option))
    selected.update(t for mapping in bindings.values() for t in mapping.values())
    for family, mapping in bindings.items():
        for role, addr in mapping.items():
            obj = compiler[family]['tables'][role]
            table(addr, obj['size'], obj['align'])
        mapping.update(groups)
    proof = dict(witnesses=witnesses, siblings=checks, local_scalar_users=local,
                 selected_tables={hex(t): [*vt[t][:3], *map(hex, vt[t][3:])] for t in sorted(selected)},
                 orphan_counts=len(orphan), descriptor_candidates=len(vt))
    return bindings, proof


def forecast(fill):
    obj = json.loads((HERE / 'objects.json').read_bytes())
    v = Masked(load_image(fill))
    evidence = wire(v)
    vt, refs = census(v.elf)
    choices, basis = solve(v, obj, vt, refs)
    rows = []
    for a, (family, key) in ROLES.items():
        row = obj[family]['callers'][key]
        assignments = choices[family]
        raw = place(a, row, assignments)
        need(len(raw) == SITES[a], 'extent')
        fields = [dict(offset=f['offset'], role=f['role'], value=assignments[f['role']]) for f in row['fields']]
        rows.append(dict(start=a, family=family, key=key, fields=fields, sha256=digest(raw)))
    return dict(target=TARGET, rows=rows), dict(wire=evidence, basis=basis, exterior=v.evidence())


def both():
    result = forecast(0)
    need(result == forecast(0xcc), 'fill-dependent result')
    return result


if __name__ == '__main__':
    need(sys.argv[1:] in ([], ['--freeze']), 'usage')
    plan, refs = both()
    for name, item in [('forecast.json', plan), ('exterior.json', refs)]:
        raw = encode(item)
        if sys.argv[1:]:
            with (HERE / name).open('xb') as out:
                out.write(raw)
        need((HERE / name).read_bytes() == raw, 'forecast drift')
        print(name, digest(raw))
    for row in plan['rows']:
        print(hex(row['start']), row['key'], ' '.join(f"+{f['offset']}={f['value']:#x}" for f in row['fields']))
