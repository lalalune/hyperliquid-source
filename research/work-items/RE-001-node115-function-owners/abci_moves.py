"""abci-lead owner moves (issue 3923, 2026-12-23): field writers registered under abci whose only caller is a struct serializer
of another component's type.
Run 14 adds the three HeightTxIndex struct serializers: each is called once, by the DelayedAction JSON writer whose id field it is.

serde derive inlines each field's key literal into these serialize_field / L1Map::serialize bodies, so each body belongs to the
struct that names the field, and that struct's owner owns the body. Check mode (default) scans .text of
artifacts/node/115/hl-node for every reference to each window start: e8/e9 rel32 calls and jumps, rip-relative lea/mov
(48/4c 8d/8b), and R_X86_64_RELATIVE addends. It asserts that every reference lies inside the named caller window and that the
caller window carries the new owner. --apply moves the windows (a label that starts with 'abci ' takes the new owner's name; the old label is kept in
moved-windows.tsv) and appends them to moved-windows.tsv. Static only.
Run from the repository root: python3 research/work-items/RE-001-node115-function-owners/abci_moves.py
"""
import argparse
import bisect
import json
import re
import struct
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress as bp  # noqa: E402

LIMITS_A, LIMITS_B = 0x275b820, 0x4d7bfa0                         # assets 21-field limits record writers
BRIDGE_A, BRIDGE_B = 0x291e600, 0x5afb950                         # Bridge2 15-field state serializers
FEES = 0x28b7cf0                                                    # FeeTracker rmp_serde SerializeStruct
DELAYED = (0x2755630, 0x3beee80, 0x4d75560)                         # action-wire DelayedAction PrettyFormatter JSON writers
MOVES = {   # window start: (new component, the only caller window)
    **{s: ('assets', LIMITS_A) for s in (0x282e3a0, 0x282e480, 0x282e670, 0x282ee90, 0x282f3f0, 0x282fbd0, 0x28304e0)},
    **{s: ('assets', LIMITS_B) for s in (0x4e0c3a0, 0x4e0d980, 0x4e0d9e0, 0x4e0df60, 0x4e0ecf0, 0x4e0f910)},
    **{s: ('bridge', BRIDGE_A) for s in (0x293dae0, 0x2940b60, 0x2d571d0)},
    **{s: ('bridge', BRIDGE_B) for s in (0x5b68680, 0x5b6aa70)},
    **{s: ('fees', FEES) for s in (0x2d55e70, 0x2d56750)},
    **{s: ('action-wire', c) for s, c in zip((0x2756230, 0x3bef260, 0x4d76070), DELAYED)},   # HeightTxIndex (DelayedAction.id)
    0x4daa060: ('fees', 0x56795d0),   # FeeTracker.code_to_referrer L1Map value writer (RE-009-abci-map-value-writers)
}


def references(elf, starts):
    text = elf.get_section_by_name('.text')
    tb, body = text['sh_addr'], text.data()
    out = {s: [] for s in starts}
    for m in re.finditer(rb'[\xe8\xe9]', body):
        i = m.start()
        if i + 5 <= len(body):
            d = tb + i + 5 + struct.unpack_from('<i', body, i + 1)[0]
            if d in out:
                out[d].append((tb + i, 'call' if body[i] == 0xe8 else 'jmp'))
    for m in re.finditer(rb'[\x48\x4c][\x8d\x8b][\x05\x0d\x15\x1d\x25\x2d\x35\x3d]', body):
        i = m.start() + 3
        if i + 4 <= len(body):
            d = tb + i + 4 + struct.unpack_from('<i', body, i)[0]
            if d in out:
                out[d].append((tb + m.start(), 'rip'))
    for sec in elf.iter_sections():
        if sec['sh_type'] == 'SHT_RELA':
            for r in sec.iter_relocations():
                if r['r_info_type'] == 8 and r['r_addend'] in out:
                    out[r['r_addend']].append((r['r_offset'], 'relative'))
    return out


def shard_paths():
    index = json.loads((ROOT / 'research/byte-windows.json').read_text())
    return ['research/byte-windows.json'] + index['shards']


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--apply', action='store_true')
    args = parser.parse_args()
    elf = ELFFile((ROOT / 'artifacts/node/115/hl-node').open('rb'))
    node = [w for w in bp.load_registry(ROOT, 'research/byte-windows.json')['windows'] if w['target'] == 'node115']
    node.sort(key=lambda w: w['start'])
    starts = [w['start'] for w in node]

    def window(a):
        k = bisect.bisect_right(starts, a) - 1
        return node[k] if k >= 0 and node[k]['start'] <= a < node[k]['end'] else None

    refs = references(elf, MOVES)
    want, total = {}, 0
    for s, (owner, caller) in sorted(MOVES.items()):
        w, c = window(s), window(caller)
        assert w and w['start'] == s and c and c['start'] == caller, hex(s)
        assert c['component'] == owner and not c.get('dependency'), (hex(caller), c['component'])
        got = refs[s]
        assert got and all(kind in ('call', 'jmp') and (window(a) or {}).get('start') == caller for a, kind in got), (hex(s), got)
        size = w['end'] - w['start']
        total += size
        want[w['id']] = (w, owner)
        print(f"{s:#x} {size} {w['id']} refs={len(got)} all {'/'.join(sorted({k for _, k in got}))} from {caller:#x} "
              f"({c['id']}, {c['component']}): '{c['label'][:70]}' was={w['component']}/{w.get('dependency', '')} -> {owner}")
    print(f'{len(want)} windows {total} bytes; every reference to each start is a call or jump inside its one caller window')
    if not args.apply:
        return
    todo = {i for i, (w, owner) in want.items() if (w['component'], w.get('dependency', '')) != (owner, '')}
    for path in shard_paths():
        p = ROOT / path
        text = p.read_text()
        doc = json.loads(text)
        changed = False
        for w in doc.get('windows', []):
            if w['id'] in todo:
                w['component'] = want[w['id']][1]
                w.pop('dependency', None)
                if w['label'].startswith('abci '):
                    w['label'] = want[w['id']][1] + w['label'][4:]
                changed = True
        if changed:
            compact = not text.startswith('{\n')
            p.write_text(json.dumps(doc, separators=(',', ':'), ensure_ascii=False) + '\n' if compact
                         else json.dumps(doc, indent=2, ensure_ascii=False) + '\n')
    with (HERE / 'moved-windows.tsv').open('a') as fh:
        for i in sorted(todo, key=lambda i: want[i][0]['start']):
            w, owner = want[i]
            old_label = w['label'] if w['label'].startswith('abci ') else ''
            fh.write('\t'.join((f"{w['start']:#x}", i, w['component'], w.get('dependency', ''), owner, '', old_label)) + '\n')


if __name__ == '__main__':
    main()
