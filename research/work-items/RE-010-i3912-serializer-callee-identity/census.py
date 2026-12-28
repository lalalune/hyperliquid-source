#!/usr/bin/env python3
"""Callee identity of every RE-010 serializer record against node #115 (issue #3912, rule h).

`RE-010-alt-action-serializers/rebuild.py` accepts a compiled function for a #115 FDE when the bytes outside
relocation fields agree and every checked operand (literals, jump tables) agrees. Call operands are only recorded.
For a library generic accepted by its code alone, the first equal body wins, so the record can name a callee of
another type than the one #115 calls (issue #3912: 0x50ac7d0, 0x50b0260 and 0x467afe0).

This script identifies each #115 call destination and compares it with the callee the record's source names:

1. compiled: the short symbols of every function of the 13 RE-010 builds whose body agrees with the #115 FDE at the
   destination (the same test `rebuild.search()` applies: equal outside relocations, no checked operand false);
2. registry: destinations that the RE-010 builds never reproduce but another packet identifies (REGISTRY below).

A call is `other` when the destination is identified and the source callee is not among its identifications.
A record with an `other` call keeps its window only when some compiled function that agrees with its #115 FDE on
the same basis calls identified functions at every identified site (`alternatives`). Otherwise a first-party payload
serializer named by its own literals stays registered with a label (`kept-callee-differs`) and any other record is
withdrawn.

    python3 census.py --build DIR   # DIR: a new or empty directory (compiled here), or the 13 units-* directories
                                    # that rebuild.build_all() left there
"""
import argparse
import collections
import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PACKET = ROOT / 'research/work-items/RE-010-alt-action-serializers'
sys.path[:0] = [str(PACKET), str(ROOT / 'tools')]
import rebuild as R  # noqa: E402
from byte_progress import load_registry  # noqa: E402

UNVALIDATED = '_ZN36node115_alt_trading_action_serialize11unvalidated1_128_$LT$impl$u20$serde_core..ser..Serialize$u20$for$u20$node115_alt_trading_action_serialize..unvalidated..Unvalidated$LT$T$GT$$GT$9serialize'
# Destinations the RE-010 builds do not reproduce, identified by a registered window of another packet.
REGISTRY = {
    0x50ba9f0: ('node115-aw-unvalidated-token-content-50ba9f0', UNVALIDATED),
    0x469a670: ('node115-aw-unvalidated-token-content-469a670', UNVALIDATED),
}
EVIDENCE = 'research/work-items/RE-005-node115-unvalidated-token-content/README.md'


def digest(data):
    return hashlib.sha256(data).hexdigest()


def read_build(directory):
    """Serializer functions of one build directory, read as rebuild.build() reads them."""
    functions, shared = {}, {}
    for path in sorted(directory.glob(R.TRIPLE + '/release/deps/*.o')):
        if path.read_bytes()[:4] == b'\x7fELF':
            found, data = R.read_object(path)
            shared.update(data)
            for name, body, fields in found:
                if 'erialize' in name and ('serde' in name or R.CRATE in name):
                    functions.setdefault((name, body), (name, body, fields))
    return [(name, body, [(f, shared.get(w[1], w) if w[0] == 'symbol' and f['kind'] == R.PC32 else w)
                          for f, w in fields]) for name, body, fields in functions.values()]


def agrees(image, start, body, fields):
    target = image.body(start)
    if len(target) != len(body):
        return False
    masked = {f['offset'] + i for f, _ in fields for i in range(4)}
    return (all(target[i] == body[i] for i in range(len(body)) if i not in masked)
            and all(R.refers(image, start, f['offset'], w) is not False for f, w in fields))


def eligible(body, fields):
    plain = [f for f, _ in fields]
    return len(body) - 4 * len(plain) >= 20 and all(f['kind'] in (2, 4, 9) and f['addend'] == -4 for f in plain)


def calls(image, start, fields):
    for f, w in fields:
        if w[0] == 'symbol' and f['kind'] == R.PLT32:
            yield f['offset'], image.operand(start, f['offset']), R.short(w[1])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build', type=Path, required=True)
    args = parser.parse_args()
    image = R.Image(R.NODE.read_bytes())
    if not args.build.exists() or not any(args.build.iterdir()):
        R.build_all(args.build)  # the 13 RE-010 layouts, through the packet's fixed checkout path
    plan = sorted(p for p in args.build.iterdir() if p.is_dir() and p.name.startswith('units-'))
    R.require(len(plan) == sum(len(v) for v in R.BUILDS.values()), 'expected the 13 RE-010 build directories')
    builds = [(p.name, read_build(p)) for p in plan]

    by_size = collections.defaultdict(list)
    for start, end in image.ends.items():
        by_size[end - start].append(start)
    agree = collections.defaultdict(list)          # #115 start -> [(build, name, body, fields)]
    for build, functions in builds:
        for name, body, fields in functions:
            if eligible(body, fields):
                for start in by_size[len(body)]:
                    if agrees(image, start, body, fields):
                        agree[start].append((build, name, body, fields))
    identified = {start: {R.short(f[1]) for f in found} for start, found in agree.items()}
    for start, (_, symbol) in REGISTRY.items():
        R.require(start not in identified, f'{start:#x} is reproduced by the builds now')
        identified[start] = {R.short(symbol)}

    def other_sites(start, fields):
        return [(o, c, s) for o, c, s in calls(image, start, fields) if c in identified and s not in identified[c]]

    records = json.loads((PACKET / 'comparison.json').read_text(encoding="utf-8"))['records']
    # The window each record has without this census: another packet's, or the one rebuild.register() writes
    # (it skips impl-serde stand-ins and the copies the reuse callee audit withdrew). Independent of this withdrawal.
    registry = {w['start']: w for w in load_registry(ROOT)['windows']
                if w['target'] == 'node115' and not w['source']['path'].startswith(R.REL + '/')}
    reuse_out = R.reuse_withdrawn(records)[0]
    for r in records:
        if r['start'] not in registry and r['start'] not in reuse_out and not r['symbol'].startswith(R.VENDORED):
            registry[r['start']] = dict(id=f"node115-alt-action-serialize-{r['start']:x}",
                                        source=dict(path=f'{R.REL}/bodies.bin'))
    rows, totals = [], collections.Counter()
    for index, r in enumerate(records):
        fields = list(zip(r['relocations'], r['refers']))
        sites = list(calls(image, r['start'], fields))
        bad = other_sites(r['start'], fields)
        if not bad:
            totals['identified' if any(c in identified for _, c, _ in sites) else 'unidentified-only'] += 1
            continue
        basis = r['basis'] if isinstance(r['basis'], str) else 'caller'
        alternatives = sorted({(R.short(name), digest(body), build) for build, name, body, alt in agree[r['start']]
                               if not other_sites(r['start'], alt)
                               and (basis == 'caller' or R.evidence(name, len(body), alt) == basis)})
        window = registry.get(r['start'])
        # A first-party payload serializer named by its own literals stays, labelled (the RE-005 reuse audit keeps
        # such copies the same way); a record accepted by code alone or through a caller is withdrawn.
        verdict = ('kept-with-alternative' if alternatives else
                   'kept-callee-differs' if R.own(r['symbol']) and basis == 'literals' else 'withdrawn')
        totals[verdict] += 1
        rows.append(dict(
            index=index, start=f"{r['start']:#x}", end=f"{r['end']:#x}", size=r['end'] - r['start'],
            symbol=r['symbol'], basis=basis, source_body_sha256=r['source_body_sha256'], verdict=verdict,
            window=window and dict(id=window['id'], source=window['source']['path']),
            sites=[dict(offset=o, source_callee=s, target_callee=f'{c:#x}', target_callee_size=image.ends[c] - c,
                        target_callee_sha256=digest(image.body(c)), target_identified_as=sorted(identified[c]))
                   for o, c, s in bad],
            alternatives=[dict(symbol=s, body_sha256=d, build=b, same_body=d == r['source_body_sha256'])
                          for s, d, b in alternatives]))
    table = dict(target_sha256=R.SHA, comparison_sha256=digest((PACKET / 'comparison.json').read_bytes()),
                 builds=[p.name for p in plan], registry_identified={f'{k:#x}': dict(window=v[0], symbol=R.short(v[1]),
                                                                                      evidence=EVIDENCE)
                                                                      for k, v in REGISTRY.items()},
                 identified_destinations=len(identified), records=len(records), totals=dict(sorted(totals.items())),
                 rows=rows)
    (HERE / 'table.json').write_text(json.dumps(table, indent=1) + '\n', encoding="utf-8")
    mine = [x for x in rows if x['window'] and x['window']['source'].startswith(R.REL + '/')]
    print(json.dumps(dict(records=len(records), identified_destinations=len(identified), **totals,
                          rows=len(rows), rows_registered_here=len(mine),
                          withdrawn_here=sum(x['verdict'] == 'withdrawn' for x in mine),
                          withdrawn_here_bytes=sum(x['size'] for x in mine if x['verdict'] == 'withdrawn'),
                          rows_registered_elsewhere=sum(1 for x in rows if x['window']) - len(mine))))


if __name__ == '__main__':
    main()
