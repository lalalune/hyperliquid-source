#!/usr/bin/env python3
"""Owner corrections for windows registered under action-dispatch in node #115 (#3924).

Static analysis only; the captured binary is read as data and never run.
For every window listed in CASES the script reads the serde VARIANTS table that the window passes to
serde_core::de::Error::unknown_variant, decodes the names through the R_X86_64_RELATIVE relocations,
finds every instruction in .text whose rip-relative operand is that table, and reports the registered owner of each
referencing function. Without arguments the result is compared with records.json; --write records it.
"""
import argparse, glob, importlib.util, json, struct, sys
from pathlib import Path

import capstone
import numpy

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
_spec = importlib.util.spec_from_file_location(
    'fde_ownership_115_owner_corrections', ROOT / 'research/work-items/RE-001-node115-fde-component-ownership/ownership.py')
ownership = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ownership)

UNKNOWN_VARIANT = '15unknown_variant'  # mangled-name part of serde_core::de::Error::unknown_variant windows
# window start -> component it is registered for after the correction
CASES = {
    0x2ba5930: 'action-wire',
    0x444f9b0: 'action-wire',
    0x2ba5c90: 'action-wire',
    0x444f660: 'action-wire',
    0x5471cb0: 'action-wire',
}
# Second kind: helpers whose only evidence is their callers and the code around them.
SETTERS = {a: 'action-wire' for a in (
    0x28d9220, 0x28d9480, 0x28d96e0, 0x28d9940,
    0x53a2eb0, 0x53a3110, 0x53a3580, 0x53a37e0, 0x53a3a40, 0x53a3ca0, 0x53a3f00, 0x53a4160)}

# Third kind: std generics registered as first-party code. Value: (component, dependency).
STD_GENERICS = {a: ('foundation', 'rust-alloc') for a in (
    0x5345600, 0x5346320, 0x5346940, 0x5346ee0, 0x5347370, 0x5347860, 0x5347ce0, 0x53482d0)}
STD_GENERICS[0x53e8770] = ('foundation', 'rust-core')

# Fourth kind: copies of drop glue whose type belongs to another component. Value: the owner. Evidence: the copy reuses
# the compiled body of a window registered for that owner (the twin named in its label), and every registered direct
# callee (the nested drop glue it calls) is registered for that owner as well.
DROP_COPIES = {0x277eab0: 'action-wire'}


deps = {}


def registry():
    rows = {}
    for path in ['research/byte-windows.json'] + sorted(str(q.relative_to(ROOT)) for q in ROOT.glob('research/byte-windows/*.json')):
        for w in json.loads((ROOT / path).read_text()).get('windows', []):
            if w.get('target') == 'node115':
                deps[w['start']] = (w['component'], w.get('dependency'))
                rows[w['start']] = (w['end'], w.get('dependency') and 'dep:' + w['dependency'] or w['component'], w['id'], path, w.get('label', ''))
    return rows


def table_of(image, start, end, unknown):
    """The VARIANTS (ptr, len) table and its length passed to the unknown_variant call."""
    code = image.data[image.offset(start):image.offset(end)]
    call = None
    for i in range(len(code) - 4):
        if code[i] == 0xe8 and start + i + 5 + struct.unpack_from('<i', code, i + 1)[0] in unknown:
            call = i
    if call is None:
        raise ValueError(f'{start:#x}: no call to unknown_variant')
    table = count = None
    for i in range(max(0, call - 40), call):
        if code[i] in (0x48, 0x4c) and code[i + 1] == 0x8d and code[i + 2] & 0xc7 == 0x05:
            va = start + i + 7 + struct.unpack_from('<i', code, i + 3)[0]
            if image.within(va, '.data.rel.ro'):
                table = va
        if 0xb8 <= code[i] <= 0xbf and i + 5 <= call:
            count = struct.unpack_from('<I', code, i + 1)[0]
    if table is None or count is None:
        raise ValueError(f'{start:#x}: VARIANTS table not found')
    names = []
    for k in range(count):
        place = table + 16 * k
        text = image.relative[place]
        length, = struct.unpack_from('<Q', image.data, image.offset(place + 8))
        names.append(image.data[image.offset(text):image.offset(text) + length].decode())
    return table, names


def references(image, fdes, target):
    base, off, size = image.sections['.text']
    text = numpy.frombuffer(image.data, dtype=numpy.uint8, count=size, offset=off)
    disp = numpy.lib.stride_tricks.sliding_window_view(text, 4).copy().view('<i4').reshape(-1)
    pos = numpy.arange(disp.size, dtype=numpy.int64)
    hits = numpy.nonzero(base + pos + 4 + disp.astype(numpy.int64) == target)[0]
    starts = sorted(fdes)
    import bisect
    candidates = set()
    for h in hits:
        va = base + int(h)
        j = bisect.bisect_right(starts, va) - 1
        if j >= 0 and va < fdes[starts[j]]:
            candidates.add(starts[j])
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    out = []
    for start in sorted(candidates):
        code = image.data[image.offset(start):image.offset(fdes[start])]
        for insn in cs.disasm(code, start):
            if any(op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP
                   and insn.address + insn.size + op.mem.disp == target for op in insn.operands):
                out.append(start)
                break
    return out


def direct_callees(image, fdes, start):
    """Unwind-range starts reached by E8 calls or E9 jumps of the function."""
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    out = set()
    for a, size, mnemonic, ops in cs.disasm_lite(image.data[image.offset(start):image.offset(fdes[start])], start):
        if mnemonic in ('call', 'jmp') and ops.startswith('0x'):
            t = int(ops, 16)
            if t in fdes and t != start:
                out.add(t)
    return sorted(out)


def direct_callers(image, fdes, target):
    """Functions holding an E8 call or E9 jump whose rel32 lands on target."""
    import bisect
    base, off, size = image.sections['.text']
    text = numpy.frombuffer(image.data, dtype=numpy.uint8, count=size, offset=off)
    disp = numpy.lib.stride_tricks.sliding_window_view(text[1:], 4).copy().view('<i4').reshape(-1)
    pos = numpy.arange(disp.size, dtype=numpy.int64)
    hits = numpy.nonzero((base + 1 + pos + 4 + disp.astype(numpy.int64) == target) & numpy.isin(text[:disp.size], (0xe8, 0xe9)))[0]
    starts = sorted(fdes)
    out = set()
    for h in hits:
        va = base + int(h)
        j = bisect.bisect_right(starts, va) - 1
        if j >= 0 and va < fdes[starts[j]] and starts[j] != target:
            out.add(starts[j])
    return sorted(out)


def first_party_locations(image, fdes, start, locations):
    """Source paths of the first-party panic Locations a function addresses."""
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    found = set()
    for insn in cs.disasm(image.data[image.offset(start):image.offset(fdes[start])], start):
        for op in insn.operands:
            if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
                path = locations.get(insn.address + insn.size + op.mem.disp)
                if path and path.startswith(ownership.FIRST_PARTY):
                    found.add(path)
    return sorted(found)


def neighbours(fdes, reg, start, skip):
    """Nearest registered functions before and after start, ignoring the cases themselves."""
    order = sorted(fdes)
    i = order.index(start)
    out = []
    for step in (-1, 1):
        j = i + step
        while order[j] in skip or not (order[j] in reg and reg[order[j]][0] == fdes[order[j]]):
            j += step
        out.append({'start': hex(order[j]), 'registered': reg[order[j]][1], 'label': reg[order[j]][4][:100]})
    return out


def derive():
    data = ownership.TARGET.read_bytes()
    image = ownership.Image(data)
    fdes = dict(ownership.load_fdes(data))
    reg = registry()
    unknown = {a for a, r in reg.items() if UNKNOWN_VARIANT in r[4]}
    out = {'target_sha256': ownership.SHA, 'cases': []}
    for start, owner in CASES.items():
        end, current, wid, path, _ = reg[start]
        if fdes.get(start) != end:
            raise ValueError(f'{start:#x}: window extent differs from its unwind range')
        table, names = table_of(image, start, end, unknown)
        refs = references(image, fdes, table)
        out['cases'].append({
            'start': hex(start), 'end': hex(end), 'bytes': end - start, 'window': wid,
            'variants_table': hex(table), 'variant_count': len(names), 'variants': names,
            'table_referenced_by': [{'start': hex(r), 'bytes': fdes[r] - r, 'registered': reg[r][1] if r in reg and reg[r][0] == fdes[r] else None} for r in refs],
            'owner': owner, 'registered': current})
    locations = image.locations()
    out['setters'] = []
    caller_paths = {}
    for start, owner in SETTERS.items():
        end, current, wid, path, _ = reg[start]
        if fdes.get(start) != end:
            raise ValueError(f'{start:#x}: window extent differs from its unwind range')
        callers = direct_callers(image, fdes, start)
        for c in callers:
            if c not in caller_paths:
                caller_paths[c] = first_party_locations(image, fdes, c, locations)
        out['setters'].append({
            'start': hex(start), 'end': hex(end), 'bytes': end - start, 'window': wid,
            'callers': [{'start': hex(c), 'bytes': fdes[c] - c, 'locations': caller_paths[c],
                         'registered': reg[c][1] if c in reg and reg[c][0] == fdes[c] else None} for c in callers],
            'neighbours': neighbours(fdes, reg, start, set(SETTERS)),
            'owner': owner, 'registered': current})
    out['std_generics'] = []
    for start, (component, dependency) in STD_GENERICS.items():
        end, current, wid, path, label = reg[start]
        if fdes.get(start) != end:
            raise ValueError(f'{start:#x}: window extent differs from its unwind range')
        out['std_generics'].append({
            'start': hex(start), 'end': hex(end), 'bytes': end - start, 'window': wid, 'label': label,
            'first_party_locations': first_party_locations(image, fdes, start, locations),
            'callees': [{'start': hex(c), 'registered': current_of(reg, fdes, c)} for c in direct_callees(image, fdes, start)],
            'owner': [component, dependency], 'registered': list(deps[start])})
    out['drop_copies'] = []
    for start, owner in DROP_COPIES.items():
        end, current, wid, path, label = reg[start]
        if fdes.get(start) != end:
            raise ValueError(f'{start:#x}: window extent differs from its unwind range')
        twin = int(label.split('(0x', 1)[1].split(')', 1)[0], 16)
        out['drop_copies'].append({
            'start': hex(start), 'end': hex(end), 'bytes': end - start, 'window': wid, 'label': label,
            'twin': {'start': hex(twin), 'bytes': reg[twin][0] - twin, 'window': reg[twin][2], 'label': reg[twin][4],
                     'registered': current_of(reg, fdes, twin)},
            'callees': [{'start': hex(c), 'registered': current_of(reg, fdes, c), 'label': reg[c][4][:120] if c in reg else None}
                        for c in direct_callees(image, fdes, start)],
            'callers': [{'start': hex(c), 'registered': current_of(reg, fdes, c)} for c in direct_callers(image, fdes, start)],
            'owner': owner, 'registered': current})
    return out


def check_drops(found, records):
    a = {c['start']: c for c in found['drop_copies']}
    b = {c['start']: c for c in records['drop_copies']}
    if set(a) != set(b):
        raise ValueError('drop copy list differs')
    for k in a:
        c = a[k]
        if c['registered'] != c['owner']:
            raise ValueError(f'{k}: registered for {c["registered"]}, not {c["owner"]}')
        if c['twin']['registered'] != c['owner'] or c['twin']['bytes'] != c['bytes']:
            raise ValueError(f'{k}: twin is not a same-size {c["owner"]} window')
        if 'drop_in_place' not in c['twin']['label']:
            raise ValueError(f'{k}: twin is not drop glue')
        owners = {x['registered'] for x in c['callees'] if x['registered'] and not x['registered'].startswith('dep:')}
        if owners - {c['owner']}:
            raise ValueError(f'{k}: first-party callees registered for {sorted(owners - {c["owner"]})}')
        if [x['start'] for x in c['callees']] != [x['start'] for x in b[k]['callees']]:
            raise ValueError(f'{k}: callees differ from the target')
        if c['end'] != b[k]['end'] or c['owner'] != b[k]['owner']:
            raise ValueError(f'{k}: extent or owner differs from the target')


def current_of(reg, fdes, start):
    if start in reg and reg[start][0] == fdes[start]:
        return reg[start][1]
    return None


def check_std(found, records):
    a = {c['start']: c for c in found['std_generics']}
    b = {c['start']: c for c in records['std_generics']}
    if set(a) != set(b):
        raise ValueError('std generic list differs')
    for k in a:
        if a[k]['registered'] != a[k]['owner']:
            raise ValueError(f'{k}: registered as {a[k]["registered"]}, not {a[k]["owner"]}')
        if a[k]['first_party_locations']:
            raise ValueError(f'{k}: addresses first-party Locations')
        if [c['start'] for c in a[k]['callees']] != [c['start'] for c in b[k]['callees']]:
            raise ValueError(f'{k}: callees differ from the target')


def check(found, records):
    if found['target_sha256'] != records['target_sha256']:
        raise ValueError('target differs')
    a = {c['start']: c for c in found['cases']}
    b = {c['start']: c for c in records['cases']}
    if set(a) != set(b):
        raise ValueError('case list differs')
    for k in a:
        if a[k]['registered'] != a[k]['owner']:
            raise ValueError(f'{k}: registered for {a[k]["registered"]}, not {a[k]["owner"]}')
        for field in ('end', 'variants_table', 'variants', 'owner'):
            if a[k][field] != b[k][field]:
                raise ValueError(f'{k}: {field} differs from the target')
        # Owners of the referencing functions are a registry snapshot; only the addresses are checked.
        if [r['start'] for r in a[k]['table_referenced_by']] != [r['start'] for r in b[k]['table_referenced_by']]:
            raise ValueError(f'{k}: table_referenced_by differs from the target')


def check_setters(found, records):
    a = {c['start']: c for c in found['setters']}
    b = {c['start']: c for c in records['setters']}
    if set(a) != set(b):
        raise ValueError('setter list differs')
    for k in a:
        if a[k]['registered'] != a[k]['owner']:
            raise ValueError(f'{k}: registered for {a[k]["registered"]}, not {a[k]["owner"]}')
        if a[k]['end'] != b[k]['end'] or a[k]['owner'] != b[k]['owner']:
            raise ValueError(f'{k}: extent or owner differs from the target')
        if [(c['start'], c['locations']) for c in a[k]['callers']] != [(c['start'], c['locations']) for c in b[k]['callers']]:
            raise ValueError(f'{k}: callers differ from the target')
        # Neighbour owners are a registry snapshot: a neighbour must stay registered for the recorded owner.
        if [(n['start'], n['registered']) for n in a[k]['neighbours']] != [(n['start'], n['registered']) for n in b[k]['neighbours']]:
            raise ValueError(f'{k}: neighbours differ from the registry')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--write', action='store_true')
    args = ap.parse_args()
    found = derive()
    for c in found['cases']:
        refs = ', '.join(f"{r['start']} ({r['registered']})" for r in c['table_referenced_by'])
        print(f"{c['start']} {c['bytes']} B table {c['variants_table']} {c['variant_count']} names: {' '.join(c['variants'])}")
        print(f'  referenced by: {refs}')
    for c in found['setters']:
        callers = ', '.join(f"{x['start']} ({' '.join(x['locations'])})" for x in c['callers'])
        near = ' | '.join(f"{n['start']} {n['registered']} {n['label'][:50]}" for n in c['neighbours'])
        print(f"{c['start']} {c['bytes']} B callers: {callers}")
        print(f"  neighbours: {near}")
    for c in found['std_generics']:
        callees = ', '.join(f"{x['start']} ({x['registered']})" for x in c['callees'])
        print(f"{c['start']} {c['bytes']} B {c['label'][:60]}; first-party Locations: {len(c['first_party_locations'])}; callees: {callees}")
    for c in found['drop_copies']:
        callees = ', '.join(f"{x['start']} ({x['registered']})" for x in c['callees'])
        callers = ', '.join(f"{x['start']} ({x['registered']})" for x in c['callers'])
        print(f"{c['start']} {c['bytes']} B drop copy; twin {c['twin']['start']} {c['twin']['bytes']} B ({c['twin']['registered']}); callees: {callees}; callers: {callers}")
    path = PACKET / 'records.json'
    if args.write:
        path.write_text(json.dumps(found, indent=1) + '\n')
        print('wrote', path.relative_to(ROOT))
    else:
        check(found, json.loads(path.read_text()))
        check_setters(found, json.loads(path.read_text()))
        check_std(found, json.loads(path.read_text()))
        check_drops(found, json.loads(path.read_text()))
        print('records.json matches the target')


if __name__ == '__main__':
    main()
