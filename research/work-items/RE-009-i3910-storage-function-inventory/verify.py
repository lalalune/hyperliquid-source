"""Check inventory.tsv against node #115. Only check 7 reads the byte-window registry (for the callee's owner).

1. Every row is a complete .text FDE extent.
2. Every B row holds a db/src Location of storage, and its rule fits the Location counts.
3. Every C row has no panic Location and every direct, address-taken or vtable caller is a counted row.
4. summary.json totals equal a recount of inventory.tsv.
5. Every B closure-body row is listed in closure-bodies.tsv and its caller chain holds:
   the body's only caller is the shim, the shim's only caller the helper, the helper's only caller the
   origin, and the origin is a counted row.
6. Negative controls: dropping one B seed or shifting a C row must fail checks 1 or 3; a wrong shim
   or origin must fail the closure chain.
7. Every C typed-callee row is listed in typed-callees.tsv: its only caller is the listed counted row, its panic
   Locations are all /rustc/ ones, and GNU objdump plus readelf show it calling the listed callee directly or
   through a .got slot; the callee is a registered window with a component and no dependency tag. Controls: a
   callee moved by 0x10 and an unlisted function are rejected.
"""
import collections, csv, json, re, subprocess, sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
sys.path.insert(0, str(PACKET))
from inventory import F_and_callers, ME, LOWER, SYSROOT, ROOT, closures, chain_ok, typed_callees, registry  # noqa: E402


def objdump_callees(start, end):
    """Direct call targets and .got-slot call targets of [start, end), decoded with GNU objdump and readelf."""
    elf = str(ROOT / 'artifacts/node/115/hl-node')
    rel = {}
    for line in subprocess.run(['readelf', '-rW', elf], capture_output=True, text=True, check=True).stdout.splitlines():
        p = line.split()
        if len(p) >= 4 and p[2] == 'R_X86_64_RELATIVE':
            rel[int(p[0], 16)] = int(p[3], 16)
    asm = subprocess.run(['objdump', '-d', '--no-show-raw-insn', '--start-address=%#x' % start, '--stop-address=%#x' % end, elf],
                         capture_output=True, text=True, check=True).stdout
    out = set()
    for m in re.finditer(r'call\s+\*0x[0-9a-f]+\(%rip\)\s+# ([0-9a-f]+)|call\s+([0-9a-f]+) ', asm):
        out.add(rel.get(int(m.group(1), 16)) if m.group(1) else int(m.group(2), 16))
    return out


def typed_ok(va, end, callers, F, typed, reg, wrong=0):
    if va not in typed:
        return False
    caller, callee = typed[va]
    callee += wrong
    w = reg.get(callee)
    return (callers[va] == {caller} and caller in COUNTED and bool(F.locations[va])
            and all(p[0].startswith(SYSROOT) for p in F.locations[va])
            and w is not None and w['component'] and not w.get('dependency')
            and callee in objdump_callees(va, end))


def load():
    return [r for r in csv.DictReader(open(PACKET / 'inventory.tsv'), delimiter='\t')]


def check(rows, F, callers):
    bad = []
    counted = {int(r['start_va'], 16) for r in rows if r['set'] in ('A', 'B', 'C')}
    COUNTED.clear(); COUNTED.update(counted)
    seeds = {c[0]: c for c in closures()}
    for r in rows:
        va, end = int(r['start_va'], 16), int(r['end_va'], 16)
        if va not in F.by or F.by[va][1] != end:
            bad.append(('not an FDE extent', r['start_va']))
            continue
        n = collections.Counter(F.component[p[0]] for p in F.locations[va] if p[0] in F.component)
        if r['set'] == 'B' and r['rule'] == 'closure-body':
            c = seeds.get(va)
            if not c or not chain_ok(callers, *c) or c[3] not in counted:
                bad.append(('closure-body chain does not hold', r['start_va']))
            continue
        if r['set'] == 'B':
            others = {k: v for k, v in n.items() if k != ME}
            fixed = {F.component[p[0]] for p in F.locations[va] if p[0] in F.component and p not in F.travels}
            ok = n[ME] and {'own-location': fixed == {ME},
                            'own-location-majority': others and n[ME] > max(others.values()),
                            'own-location-upward': others and set(others) <= LOWER}.get(r['rule'])
            if not ok:
                bad.append(('B rule does not hold', r['start_va']))
        if r['set'] == 'C' and r['rule'].startswith('typed-callee'):
            if not typed_ok(va, end, callers, F, TYPED, REG):
                bad.append(('typed-callee rule does not hold', r['start_va']))
            continue
        if r['set'] == 'C':
            if F.locations[va] or not callers[va] or not callers[va] <= counted:
                bad.append(('C caller rule does not hold', r['start_va']))
    return bad


COUNTED = set()
TYPED, REG = typed_callees(), registry()


def with_c_row(rows, F, callers):
    """rows, or, once every private callee is registered and no C row is left, rows with one A row relabelled C: an A row
    without a Location whose callers are all counted, so that the C controls still test the caller rule."""
    if any(r['set'] == 'C' for r in rows):
        return rows
    counted = {int(r['start_va'], 16) for r in rows if r['set'] in ('A', 'B', 'C')}
    for r in rows:
        va = int(r['start_va'], 16)
        if r['set'] == 'A' and not F.locations[va] and callers[va] and callers[va] <= counted - {va}:
            return [dict(r, set='C', rule='private-callee;control') if x is r else x for x in rows]
    raise SystemExit('no row can stand in for the C controls')


def main():
    F, callers = F_and_callers()
    rows = load()
    bad = check(rows, F, callers)
    counted = [r for r in rows if r['set'] in ('A', 'B', 'C')]
    summary = json.loads((PACKET / 'summary.json').read_text())['total_function_windows']
    recount = {'functions': len(counted), 'bytes': sum(int(r['size']) for r in counted)}
    if {k: summary[k] for k in recount} != recount:
        bad.append(('summary differs', recount))
    controls = {}
    rows = with_c_row(rows, F, callers)
    controls['unchanged_rows_pass'] = not check(rows, F, callers)
    c_rows = [int(r['start_va'], 16) for r in rows if r['set'] == 'C' and r['rule'].startswith('private-callee')]
    seed = next(r for r in rows if r['set'] in ('A', 'B') and any(int(r['start_va'], 16) in callers[c] for c in c_rows))
    dropped = [r for r in rows if r is not seed]
    controls['drop_caller_seed_breaks_C'] = any(k[0].startswith('C') for k in check(dropped, F, callers))
    c = next(r for r in rows if r['set'] == 'C')
    shifted = [dict(r, start_va=hex(int(r['start_va'], 16) + 4)) if r is c else r for r in rows]
    controls['shift_C_start_rejected'] = bool(check(shifted, F, callers))
    if closures():
        body, shim, helper, origin = closures()[0]
        controls['closure_wrong_shim_rejected'] = not chain_ok(callers, body, shim + 0x10, helper, origin)
        controls['closure_wrong_origin_rejected'] = not chain_ok(callers, body, shim, helper, origin + 0x10)
    t = next((r for r in rows if r['rule'].startswith('typed-callee')), None)
    if t is not None:
        tva, tend = int(t['start_va'], 16), int(t['end_va'], 16)
        controls['typed_wrong_callee_rejected'] = not typed_ok(tva, tend, callers, F, TYPED, REG, wrong=0x10)
        controls['typed_unlisted_rejected'] = not typed_ok(tva, tend, callers, F, {}, REG)
    out = {'rows': len(rows), 'counted': recount, 'failures': bad[:20], 'failure_count': len(bad), 'negative_controls': controls}
    print(json.dumps(out, indent=1))
    return 0 if not bad and all(controls.values()) else 1


if __name__ == '__main__':
    sys.exit(main())
