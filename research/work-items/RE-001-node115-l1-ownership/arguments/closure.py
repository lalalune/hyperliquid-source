"""Join all 97 argument positions to callers, FDEs, data slots and results."""
import json
import sys
from collections import defaultdict, Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import inventory as inv
from inventory import own, check, sha
import action_wire_error_display_115 as display

inv.BASE = '862c4a7a05510618ba224eb43b805464bcd01158'


def main():
    im, ranges, rows = own.graph(3)
    ends = dict(ranges)
    reg, digest, _ = inv.catalogue(im, ends)
    edges, incoming, loc, _, slots, _ = inv.graph(im, ends, rows)
    positions = defaultdict(list)
    for tag, _, kind, _, args in display.build_model(display.Image(im.data)):
        if kind == 'T':
            for i, (fn, (mode, offset)) in enumerate(args):
                positions[fn].append([tag, i, mode, offset])
    check(len(positions) == 26 and sum(map(len, positions.values())) == 97, 'positions')
    doc = json.loads((HERE/'comparison.json').read_bytes())
    check(doc['sha256'] == own.SHA, 'probe')
    probes = {r['start']: r for r in doc['records']}
    check(probes.keys() == positions.keys()-reg.keys(), 'registry intersection')
    results = []
    counts = Counter()
    for a, uses in sorted(positions.items()):
        check((a, 'A') in edges[display.ENTRY] or
              (a, 'B') in edges[display.ENTRY], hex(a))
        if a in probes:
            r = probes[a]
            off = im.offset(a)
            check(r['end'] == ends[a] and r['relocation_qualified'] and
                  r['target_hex'] == im.data[off:off+ends[a]-a].hex(), hex(a))
            owner, kind = ('library-shape' if a in (0x3d526f0, 0x46dd7b0) else 'adapter'), 'probe'
        else:
            owner, kind, _ = reg[a]
        counts[owner] += 1
        results.append(dict(start=hex(a), end=hex(ends[a]), allocation=owner, comparison=kind,
                            arguments=uses, slots=sorted(map(hex, slots[a])),
                            locations=sorted(loc[a]),
                            incoming=sorted((hex(b), k) for b, k in incoming[a]),
                            outgoing=sorted((hex(b), k) for b, k in edges[a])))
    out = dict(target_sha256=own.SHA, revision=inv.BASE, catalogue_sha256=digest,
               fdes=len(ranges), counts=counts, formatters=results)
    body = json.dumps(out, indent=2, sort_keys=True)+'\n'
    path = HERE/'closure.json'
    if '--write' in sys.argv:
        path.write_text(body)
    check(path.read_text() == body, 'closure')
    print(own.SHA, inv.BASE, sha(body.encode()))
    print(len(ranges), 'FDEs', len(positions), 'formatters', sum(map(len, positions.values())), 'arguments')
    print(dict(counts))


if __name__ == '__main__':
    main()
