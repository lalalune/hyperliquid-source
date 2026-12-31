"""Call targets of the evm function inventory in node #115 and whether each is compared (issue #3918).

The captured binary is read as data and never run. Functions, direct calls, tail jumps and RIP-relative operands come
from RE-001-node115-function-owners decode.load() (capstone). The counted set is every row of
RE-011-i3918-evm-function-inventory-115/inventory.tsv (the counted rows: sets A, B, C, M and V; rows marked library or open are left out).

A target is a function start (an .eh_frame FDE start) other than the caller that a counted function
  call     calls directly,
  jmp      jumps to directly from inside the function to outside it,
  lea      loads the address of (lea rip-relative),
  got      reaches through a .got slot (call or mov rip-relative into .got); the slot is resolved through its
           R_X86_64_RELATIVE addend in .rela.dyn (R_X86_64_GLOB_DAT slots name a dynamic import instead).
Each distinct target is classified counted (a counted inventory row), registered (a node115 window starts there,
any component) or unregistered (no window; the RE-001 owners.tsv.gz owner, class and rule are listed).
compare_state is the best state of a window with exactly the target's FDE extent in the generated
research/catalogue/byte-coverage.json: raw-equal, relocation-only, differs or uncompared.
Usage: python3 calltargets.py [--out DIR]   writes targets.tsv, got.tsv and summary.json (to DIR if given).
"""
import collections, csv, gzip, json, sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
ELF = ROOT / 'artifacts/node/115/hl-node'
OWN = ROOT / 'research/work-items/RE-001-node115-function-owners'
INVENTORY = ROOT / 'research/work-items/RE-011-i3918-evm-function-inventory-115/inventory.tsv'
sys.path.insert(0, str(OWN))
import decode  # noqa: E402


def registry():
    index = json.loads((ROOT / 'research/byte-windows.json').read_text())
    windows = list(index['windows'])
    for shard in index['shards']:
        windows += json.loads((ROOT / shard).read_text())['windows']
    return dict((w['start'], w) for w in windows if w['target'] == 'node115')


def got_slots():
    with ELF.open('rb') as fh:
        elf = ELFFile(fh)
        got = elf.get_section_by_name('.got')
        lo, hi = got['sh_addr'], got['sh_addr'] + got['sh_size']
        slots = dict()
        dynsym = elf.get_section_by_name('.dynsym')
        names = dict()
        for r in elf.get_section_by_name('.rela.dyn').iter_relocations():
            if lo <= r['r_offset'] < hi:
                slots[r['r_offset']] = (r['r_info_type'], r['r_addend'])
                if r['r_info_sym']:
                    names[r['r_offset']] = dynsym.get_symbol(r['r_info_sym']).name
    return lo, hi, slots, names
    return lo, hi, slots


def compare_state():
    cov = json.loads((ROOT / 'research/catalogue/byte-coverage.json').read_text())
    state = dict()
    for w in cov['windows']:
        if w.get('target') != 'node115':
            continue
        s = 'raw-equal' if w['raw_equal'] else 'relocation-only' if w.get('relocation_qualified') else 'differs'
        order = ['raw-equal', 'relocation-only', 'differs']
        old = state.get((w['start'], w['end']))
        if old is None or order.index(s) < order.index(old):
            state[(w['start'], w['end'])] = s
    return state


def counted_set():
    rows = list(csv.DictReader(INVENTORY.open(), delimiter='\t'))
    return dict((int(r['start_va'], 16), int(r['end_va'], 16)) for r in rows if r['set'] in ("A", "B", "C", "M", "V"))


def edges(fs, counted, got):
    lo, hi, slots, names = got
    out = []
    gotuse = []
    for a in sorted(counted):
        f = fs[a]
        for at, is_call, to in f[4]:
            if to in fs and to != a:
                out.append((a, to, 'call' if is_call else 'jmp'))
        for at, kind, to in f[5]:
            if kind == 'lea' and to in fs and to != a:
                out.append((a, to, 'lea'))
            elif lo <= to < hi:
                typ, add = slots.get(to, (None, None))
                gotuse.append((a, at, kind, to, typ, add, names.get(to, '')))
                if typ == 8 and add in fs and add != a:
                    out.append((a, add, 'got'))
    return out, gotuse


def main():
    out = Path(sys.argv[sys.argv.index('--out') + 1]) if '--out' in sys.argv else PACKET
    fs = dict((f[0], f) for f in decode.load())
    counted = counted_set()
    got = got_slots()
    reg = registry()
    state = compare_state()
    rows = gzip.open(OWN / 'owners.tsv.gz', 'rt').read().splitlines()
    head = rows[0].split('\t')
    own = dict((int(r.split('\t')[0], 16), dict(zip(head, r.split('\t')))) for r in rows[1:])
    e, gotuse = edges(fs, counted, got)
    callers = collections.defaultdict(set)
    how = collections.defaultdict(set)
    for a, t, k in e:
        callers[t].add(a)
        how[t].add(k)
    out_rows = []
    for t in sorted(callers):
        size = fs[t][1] - fs[t][0]
        w = reg.get(t)
        o = own.get(t, dict())
        if t in counted:
            cls, comp = 'counted', 'evm'
        elif w:
            cls, comp = 'registered', w['component'] + ('/' + w['dependency'] if w.get('dependency') else '')
        else:
            cls, comp = 'unregistered', ''
        out_rows.append(dict(target_va=hex(t), size=size, cls=cls, component=comp,
                             window_id=w['id'] if w else '', how=','.join(sorted(how[t])),
                             counted_callers=len(callers[t]),
                             compare_state=state.get((t, fs[t][1]), 'uncompared'),
                             owners_owner=o.get('owner', ''), owners_class=o.get('class', ''),
                             owners_rule=o.get('rule', '')))
    cols = list(out_rows[0])
    with (out / 'targets.tsv').open('w', newline='') as fh:
        wr = csv.DictWriter(fh, cols, delimiter='\t', lineterminator='\n')
        wr.writeheader()
        wr.writerows(out_rows)
    with (out / 'got.tsv').open('w', newline='') as fh:
        wr = csv.writer(fh, delimiter='\t', lineterminator='\n')
        wr.writerow(['caller_va', 'offset', 'kind', 'slot_va', 'reloc_type', 'addend', 'addend_is_function', 'symbol'])
        for a, at, kind, to, typ, add, name in sorted(gotuse):
            wr.writerow([hex(a), at, kind, hex(to), typ, hex(add) if add is not None else '', int(add in fs), name])
    by_class = collections.defaultdict(lambda: [0, 0])
    by_comp = collections.defaultdict(lambda: [0, 0])
    by_owner = collections.defaultdict(lambda: [0, 0])
    for r in out_rows:
        by_class[r['cls']][0] += 1
        by_class[r['cls']][1] += r['size']
        if r['cls'] == 'registered':
            by_comp[r['component']][0] += 1
            by_comp[r['component']][1] += r['size']
        if r['cls'] == 'unregistered':
            k = r['owners_owner'] + ' (' + r['owners_class'] + ')'
            by_owner[k][0] += 1
            by_owner[k][1] += r['size']
    slots = sorted(set(g[3] for g in gotuse))
    by_state = collections.Counter(r['compare_state'] for r in out_rows)
    imports = sorted(set(g[6] for g in gotuse if g[6]))
    unreg = [r for r in out_rows if r['cls'] == 'unregistered']
    summary = dict(target_sha256=decode.SHA, counted_functions=len(counted),
                   counted_bytes=sum(b - a for a, b in counted.items()),
                   edges=len(e), distinct_targets=len(out_rows),
                   edges_by_kind=dict(collections.Counter(k for _, _, k in e)),
                   got_slots=len(slots), got_sites=len(gotuse),
                   got_slots_relative_to_function=len(set(g[3] for g in gotuse if g[4] == 8 and g[5] in fs)),
                   got_imports=imports,
                   by_compare_state=dict(sorted(by_state.items())),
                   not_raw_equal=[[r['target_va'], r['size'], r['cls'], r['component'], r['compare_state']]
                                  for r in out_rows if r['compare_state'] != 'raw-equal'],
                   by_class=dict((k, dict(targets=v[0], bytes=v[1])) for k, v in sorted(by_class.items())),
                   registered_by_component=dict((k, dict(targets=v[0], bytes=v[1])) for k, v in sorted(by_comp.items())),
                   unregistered_by_owner=dict((k, dict(targets=v[0], bytes=v[1]))
                                              for k, v in sorted(by_owner.items(), key=lambda kv: -kv[1][1])),
                   unregistered=[[r['target_va'], r['size'], r['how'], r['owners_owner']]
                                 for r in sorted(unreg, key=lambda r: -r['size'])])
    (out / 'summary.json').write_text(json.dumps(summary, indent=1, sort_keys=True) + '\n')
    print(json.dumps(dict((k, summary[k]) for k in ('counted_functions', 'counted_bytes', 'edges', 'edges_by_kind',
                                                     'distinct_targets', 'got_slots', 'got_sites',
                                                     'got_slots_relative_to_function', 'got_imports',
                                                     'by_class', 'by_compare_state')), sort_keys=True))


if __name__ == '__main__':
    main()
