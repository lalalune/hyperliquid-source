#!/usr/bin/env python3
"""Write suspects.tsv, tracker-serializers.tsv, largest.tsv and gaps.tsv from the binary and the stored owner table.

suspects            the functions named in issue #11362 as possibly listed under the wrong component
tracker-serializers every function that loads the field names name, hsc and i
largest             the 20 largest functions without an overlapping comparison window
gaps                .text ranges of 32 bytes or more that no function record covers
"""
import csv, sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
sys.path.insert(0, str(PACKET))
import decode  # noqa: E402
from features import Features  # noqa: E402
from owners import stored, tsv  # noqa: E402

TRACKER = 'writes the fields name, hsc, i; only decoders of RawSignatureTracker (l1/src/raw_signature_tracker.rs) read them through the field readers'
SUSPECTS = {
    0x2aeaef0: ('component:node-runtime', 'holds node/src/hl_node.rs and node/src/node.rs Locations and its caller belongs to hl_node.rs; the info_server Locations are a minority'),
    0x2bac580: ('component:dex-registry', 'variant reader of MainOrHip3; its caller names the type'),
    0x5479010: ('component:dex-registry', 'variant reader of MainOrHip3; its caller names the type'),
    0x44643f0: ('component:dex-registry', 'same masked body as the two above and its caller names MainOrHip3; registered with a dependency tag'),
    **{a: ('component:l1-shared', TRACKER) for a in (0x28a6990, 0x28a7a80, 0x28a81d0, 0x28a8ea0, 0x5370490, 0x5370950, 0x5371b90, 0x53735b0)}}
READERS = (0x18b42c0, 0x3038d70, 0x48810e0)


def rebuild():
    x = Features(decode.Image(), decode.load())
    rows = {int(r['start_va'], 16): r for r in csv.DictReader(stored('owners.tsv').splitlines(), delimiter='\t')}
    for r in READERS:
        if not (x.callers[r] and all(x.types[c] == {'RawSignatureTracker'} for c in x.callers[r])):
            raise AssertionError()
    called_by = lambda a: ' '.join(f'{c:#x}={rows[c]["owner"] or "unknown"}' + ''.join(f'[{t}]' for t in sorted(x.types[c])) for c in sorted(x.callers.get(a, ()))[:4])
    suspects = [(f'{a:#x}', x.size[a], rows[a]['registered_as'], rows[a]['inventories'], rows[a]['class'], rows[a]['owner'], rows[a]['rule'], owner, why, called_by(a))
                for a, (owner, why) in SUSPECTS.items()]
    trackers = [(f'{a:#x}', x.size[a], rows[a]['registered_as'], rows[a]['inventories'], called_by(a)) for a in x.by if {'name', 'hsc', 'i'} <= x.texts[a]]
    free = sorted((a for a in x.by if rows[a]['compared'] == '0'), key=lambda a: (-x.size[a], a))[:20]
    largest = [(f'{a:#x}', x.size[a], rows[a]['class'], rows[a]['owner'], rows[a]['rule'], rows[a]['evidence'], called_by(a)) for a in free]
    base, _, size, _ = x.image.sections['.text']
    gaps, at = [], base
    for a, end in sorted((f[0], f[1]) for f in x.functions) + [(base + size, base + size)]:
        if a - at >= 32:
            gaps.append((f'{at:#x}', f'{a:#x}', a - at))
        at = max(at, end)
    return {'suspects.tsv': tsv(('start_va', 'size', 'registered_as', 'inventories', 'class', 'rule_owner', 'rule', 'proposed_owner', 'why', 'direct_callers'), suspects),
            'tracker-serializers.tsv': tsv(('start_va', 'size', 'registered_as', 'inventories', 'direct_callers'), trackers),
            'largest.tsv': tsv(('start_va', 'size', 'class', 'owner', 'rule', 'evidence', 'direct_callers'), largest),
            'gaps.tsv': tsv(('start_va', 'end_va', 'size'), gaps)}


if __name__ == '__main__':
    for name, text in rebuild().items():
        if '--check' in sys.argv:
            if (PACKET / name).read_text() != text:
                raise SystemExit(f'{name}: the rebuilt table differs')
        else:
            (PACKET / name).write_text(text)
        print(name, text.count('\n') - 1, 'rows')
