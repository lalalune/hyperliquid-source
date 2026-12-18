"""RE-007 #3916: functions that registered risk windows of node #115 call or take the address of, and that no
registered node115 window covers. Reads the captured file; never runs it.

A reference is a decoded instruction of a risk window that is one of: call rel32 (e8), jmp rel32 (e9),
call/jmp through a RIP-relative pointer slot (ff 15 / ff 25) whose R_X86_64_RELATIVE addend is a function,
or lea reg, [rip+disp32] whose destination is a function start. A target counts when it is the start of a
complete .eh_frame FDE outside the calling window. The owner column comes from
RE-001-node115-function-owners/owners.tsv.gz and is context, not proof."""
import bisect, collections, csv, gzip, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import verify

OWNERS = verify.ROOT / 'research/work-items/RE-001-node115-function-owners/owners.tsv.gz'


def refs(target, start, end):
    """(site, kind, dest) for every reference instruction of [start, end)."""
    code = target.read(start, end - start)
    for site, size, _, _ in target.md.disasm_lite(code, start):
        raw = code[site - start:site - start + size]
        nxt = site + size
        disp = int.from_bytes(raw[-4:], 'little', signed=True) if size >= 5 else None
        if size == 5 and raw[0] in (0xE8, 0xE9):
            yield site, 'call' if raw[0] == 0xE8 else 'jmp', nxt + disp
            continue
        body = raw[1:] if raw[0] & 0xF0 == 0x40 else raw
        if len(body) == 6 and body[0] == 0xFF and body[1] in (0x15, 0x25):
            slot = nxt + disp
            if slot in target.rel:
                yield site, 'icall' if body[1] == 0x15 else 'ijmp', target.rel[slot]
        elif len(body) == 6 and body[0] == 0x8D and body[1] & 0xC7 == 0x05:
            yield site, 'lea', nxt + disp


def main():
    target, windows = verify.Target(), verify.registry()
    spans = sorted((w['start'], w['end']) for w in windows.values())
    lows = [s for s, _ in spans]

    def covered(va):
        i = bisect.bisect_right(lows, va) - 1
        return i >= 0 and spans[i][0] <= va < spans[i][1]

    owners = {}
    with gzip.open(OWNERS, 'rt') as stream:
        for row in csv.DictReader(stream, delimiter='\t'):
            owners[int(row['start_va'], 16)] = (row['class'], row['owner'], row['rule'])
    risk = sorted({(w['start'], w['end']) for w in windows.values() if w.get('component') == 'risk'})
    edges, kinds = collections.defaultdict(set), collections.defaultdict(set)
    for start, end in risk:
        for site, kind, dest in refs(target, start, end):
            if dest in target.fdes and not start <= dest < end:
                edges[dest].add(start)
                kinds[dest].add(kind)
    verify.check(0x29F9D30 in edges[0x24E5D00], 'missed the known call 0x29f9d9f -> 0x24e5d00')
    verify.check(covered(0x24E5D00), 'known covered target not covered')
    open_ = sorted((d for d in edges if not covered(d)),
                   key=lambda d: (owners.get(d, ('', 'unknown', ''))[1], d))
    with (HERE / 'calltargets.tsv').open('w') as out:
        out.write('start_va\tend_va\tbytes\tkinds\tcallers\towner_class\towner\towner_rule\n')
        for d in open_:
            cls, own, rule = owners.get(d, ('', 'unknown', ''))
            out.write(f"{d:#x}\t{target.fdes[d]:#x}\t{target.fdes[d] - d}\t{','.join(sorted(kinds[d]))}\t"
                      f"{' '.join(hex(c) for c in sorted(edges[d]))}\t{cls}\t{own or 'unknown'}\t{rule}\n")
    print(f'risk windows {len(risk)}, {sum(e - s for s, e in risk)} B; referenced functions outside them {len(edges)}')
    print(f'not covered by any node115 window: {len(open_)} functions, {sum(target.fdes[d] - d for d in open_)} B')
    by = collections.Counter(); size = collections.Counter()
    for d in open_:
        own = owners.get(d, ('', 'unknown', ''))[1] or 'unknown'
        by[own] += 1
        size[own] += target.fdes[d] - d
    for own, n in by.most_common():
        print(f'  {own}: {n} functions, {size[own]} B')


if __name__ == '__main__':
    main()
