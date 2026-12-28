"""Check inventory.tsv against node #115 without using the byte-window registry.

1. Every row is a complete .text FDE extent.
2. Every B row holds a node/src Location of node-runtime, and its rule fits the Location counts.
3. Every C row has no panic Location and every direct, address-taken or vtable caller is a counted row.
4. summary.json totals equal a recount of inventory.tsv.
5. Negative controls: dropping one B seed or shifting a C row must fail checks 1 or 3.
"""
import collections, csv, json, sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
sys.path.insert(0, str(PACKET))
from inventory import F_and_callers, ME, LOWER, OWN_TYPE_SERDE, ROOT  # noqa: E402
import re, subprocess  # noqa: E402
from elftools.elf.elffile import ELFFile  # noqa: E402

ELF = ROOT / 'artifacts/node/115/hl-node'


def own_type_serde_holds(va, end, table):
    """The function loads the &str slot reading 'struct <Type> ', its Locations are vendored serde ones, src defines Type."""
    t, slot, src = table[va]
    txt = subprocess.run(['objdump', '-d', '--no-show-raw-insn', '--start-address=%#x' % va, '--stop-address=%#x' % end, str(ELF)],
                         capture_output=True, text=True, check=True).stdout
    if not re.search(r'lea\s+-?0x[0-9a-f]+\(%%rip\),%%[a-z0-9]+\s+# %x\b' % slot, txt):
        return False
    with open(ELF, 'rb') as f:
        e = ELFFile(f)
        addend = next((r['r_addend'] for r in e.get_section_by_name('.rela.dyn').iter_relocations() if r['r_offset'] == slot), None)
        if addend is None:
            return False

        def rd(a, n):
            for s in e.iter_segments():
                if s['p_type'] == 'PT_LOAD' and s['p_vaddr'] <= a < s['p_vaddr'] + s['p_filesz']:
                    f.seek(s['p_offset'] + a - s['p_vaddr'])
                    return f.read(n)
        text = rd(addend, int.from_bytes(rd(slot + 8, 8), 'little')).decode('ascii', 'replace')
    defined = re.search(r'\bstruct %s\b' % t, (ROOT / src).read_text()) is not None
    return text.startswith('struct %s ' % t) and defined


def load():
    return [r for r in csv.DictReader(open(PACKET / 'inventory.tsv'), delimiter='\t')]


def check(rows, F, callers, table=OWN_TYPE_SERDE):
    bad = []
    counted = {int(r['start_va'], 16) for r in rows if r['set'] in ('A', 'B', 'C')}
    for r in rows:
        va, end = int(r['start_va'], 16), int(r['end_va'], 16)
        if va not in F.by or F.by[va][1] != end:
            bad.append(('not an FDE extent', r['start_va']))
            continue
        n = collections.Counter(F.component[p[0]] for p in F.locations[va] if p[0] in F.component)
        if r['set'] == 'B':
            others = {k: v for k, v in n.items() if k != ME}
            fixed = {F.component[p[0]] for p in F.locations[va] if p[0] in F.component and p not in F.travels}
            ok = n[ME] and {'own-location': fixed == {ME},
                            'own-location-majority': others and n[ME] > max(others.values()),
                            'own-location-upward': others and set(others) <= LOWER}.get(r['rule'])
            if not ok:
                bad.append(('B rule does not hold', r['start_va']))
        if r['set'] == 'C' and r['rule'].startswith('own-type-serde'):
            vendored = all('/z_vendor/serde' in p[0] for p in F.locations[va])
            if va not in table or not vendored or not callers[va] <= counted or not own_type_serde_holds(va, end, table):
                bad.append(('C own-type-serde rule does not hold', r['start_va']))
        elif r['set'] == 'C':
            if F.locations[va] or not callers[va] or not callers[va] <= counted:
                bad.append(('C caller rule does not hold', r['start_va']))
    return bad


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
    # The last private callee moved to A. Replay its former C classification
    # for the caller and extent controls without changing the measured rows.
    private = rows
    if not any(r['set'] == 'C' for r in rows):
        private = [dict(r, set='C', rule='private-callee;call') if r['start_va'] == '0x2a9ae10' else r for r in rows]
        controls['former_private_callee_holds'] = not check(private, F, callers)
    c_callers = set().union(*(callers[int(r['start_va'], 16)] for r in private if r['set'] == 'C'))
    seed = next(r for r in private if r['set'] == 'B' and r['rule'] == 'own-location' and int(r['start_va'], 16) in c_callers)
    dropped = [r for r in private if r is not seed]
    controls['drop_one_B_seed_breaks_C'] = any(k[0].startswith('C') for k in check(dropped, F, callers))
    wrong = {va: ('VisorKind',) + x[1:] for va, x in OWN_TYPE_SERDE.items()}
    # The OWN_TYPE_SERDE rows may since be registered (set A); probe them as C own-type-serde rows so the control is never vacuous.
    probe = [dict(r, set='C', rule='own-type-serde;call') if int(r['start_va'], 16) in OWN_TYPE_SERDE else r for r in rows]
    own = lambda table: [k for k in check(probe, F, callers, table) if k[0].startswith('C own-type')]
    controls['own_type_serde_right_type_holds'] = not own(OWN_TYPE_SERDE)
    controls['own_type_serde_wrong_type_rejected'] = bool(own(wrong))
    c = next(r for r in private if r['set'] == 'C')
    shifted = [dict(r, start_va=hex(int(r['start_va'], 16) + 4)) if r is c else r for r in private]
    controls['shift_C_start_rejected'] = bool(check(shifted, F, callers))
    out = {'rows': len(rows), 'counted': recount, 'failures': bad[:20], 'failure_count': len(bad), 'negative_controls': controls}
    print(json.dumps(out, indent=1))
    return 0 if not bad and all(controls.values()) else 1


if __name__ == '__main__':
    sys.exit(main())
