"""Independent check of targets.tsv and got.tsv: GNU objdump and readelf instead of capstone and pyelftools.

objdump disassembles exactly the FDE extent of each of the 192 counted serialization functions. Direct calls, direct
jumps that leave the function and RIP-relative lea operands that land on a function start (owners.tsv.gz) are edges.
RIP-relative operands that land in .got are GOT uses; readelf -r gives each slot's relocation, and an
R_X86_64_RELATIVE addend that is a function start is a got edge. The target set, the caller count of every target,
each target size, the set of GOT slots and the GOT edges must equal the committed tables.
Negative controls: dropping the only caller of one target, moving one target by one byte, and dropping one GOT
slot must each be detected.
Usage: python3 verify.py   (exit status 0 when everything agrees)
"""
import collections, csv, gzip, re, subprocess, sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
ELF = ROOT / 'artifacts/node/115/hl-node'
OWNERS = ROOT / 'research/work-items/RE-001-node115-function-owners/owners.tsv.gz'
INVENTORY = ROOT / 'research/work-items/RE-005-node115-serialization-codec-closure/inventory.tsv'
BR = re.compile(r'^\s*([0-9a-f]+):\s+(call|j[a-z]+)\s+([0-9a-f]+) <')
RIP = re.compile(r'^\s*([0-9a-f]+):\s+([a-z]+)\s+.*\(%rip\).*\x23 ([0-9a-f]+)')


def sections():
    txt = subprocess.run(['readelf', '-SW', str(ELF)], capture_output=True, text=True, check=True).stdout
    for line in txt.splitlines():
        c = line.replace('[ ', '[').split()
        if len(c) > 5 and c[1] == '.got':
            return int(c[3], 16), int(c[3], 16) + int(c[5], 16)
    raise SystemExit('no .got')


def relocs(lo, hi):
    out = dict()
    txt = subprocess.run(['readelf', '-rW', str(ELF)], capture_output=True, text=True, check=True).stdout
    for line in txt.splitlines():
        c = line.split()
        if len(c) >= 4 and re.fullmatch('[0-9a-f]{16}', c[0]):
            off = int(c[0], 16)
            if lo <= off < hi:
                if c[2] == 'R_X86_64_RELATIVE':
                    out[off] = ('RELATIVE', int(c[3], 16))
                else:
                    out[off] = (c[2], c[4].split('@')[0])
    return out


def decode(fn, starts, lo, hi):
    edges, gots = [], []
    for a, e in fn:
        txt = subprocess.run(['objdump', '-d', '--no-show-raw-insn', '--start-address=%#x' % a,
                              '--stop-address=%#x' % e, str(ELF)], capture_output=True, text=True, check=True).stdout
        for line in txt.splitlines():
            m = BR.match(line)
            if m and '*' not in line:
                to = int(m.group(3), 16)
                if m.group(2) == 'call' or not a <= to < e:
                    if to in starts and to != a:
                        edges.append((a, to))
                continue
            m = RIP.match(line)
            if m:
                to = int(m.group(3), 16)
                if m.group(2) == 'lea' and to in starts and to != a:
                    edges.append((a, to))
                elif lo <= to < hi:
                    gots.append((a, to))
    return edges, gots


def compare(edge_list, rows, starts):
    callers = collections.defaultdict(set)
    for a, t in edge_list:
        callers[t].add(a)
    bad = []
    listed = dict((int(r['target_va'], 16), r) for r in rows)
    if set(listed) != set(callers):
        bad.append('target sets differ: %d only listed, %d only objdump' % (len(set(listed) - set(callers)),
                                                                          len(set(callers) - set(listed))))
    for t, r in listed.items():
        if t not in starts:
            bad.append('%s is not a function start' % r['target_va'])
        elif int(r['size']) != starts[t] - t:
            bad.append('%s size' % r['target_va'])
        if t in callers and len(callers[t]) != int(r['counted_callers']):
            bad.append('%s callers %d != %s' % (r['target_va'], len(callers[t]), r['counted_callers']))
    return bad


def compare_got(gots, got_rows):
    if len(set(gots)) != len(gots):
        return ["duplicate got uses in objdump scan"]
    listed = set((int(r['caller_va'], 16), int(r['slot_va'], 16)) for r in got_rows)
    return [] if set(gots) == listed else ['got uses differ: %d only listed, %d only objdump'
                                           % (len(listed - set(gots)), len(set(gots) - listed))]


def main():
    starts = dict()
    for line in gzip.open(OWNERS, 'rt').read().splitlines()[1:]:
        c = line.split('\t')
        starts[int(c[0], 16)] = int(c[1], 16)
    fn = sorted((int(r['start'], 16), int(r['end'], 16)) for r in csv.DictReader(INVENTORY.open(), delimiter='\t')
                if r['owner'] == 'serialization')
    rows = list(csv.DictReader((PACKET / 'targets.tsv').open(), delimiter='\t'))
    got_rows = list(csv.DictReader((PACKET / 'got.tsv').open(), delimiter='\t'))
    lo, hi = sections()
    rel = relocs(lo, hi)
    edges, gots = decode(fn, starts, lo, hi)
    gots = sorted(set(gots))
    for a, s in gots:
        kind, value = rel.get(s, (None, None))
        if kind == 'RELATIVE' and value in starts and value != a:
            edges.append((a, value))
    bad = compare(sorted(set(edges)), rows, starts) + compare_got(gots, got_rows)
    for r in got_rows:
        kind, value = rel.get(int(r['slot_va'], 16), (None, None))
        want = ('RELATIVE', int(r['addend'], 16)) if r['reloc_type'] == '8' else ('R_X86_64_GLOB_DAT', r['symbol'])
        if (kind, value) != want:
            bad.append('slot %s relocation %s %s' % (r['slot_va'], kind, value))
    slots = sorted(set(s for _, s in gots))
    imports = sorted(set(v for s in slots for k, v in [rel.get(s, (None, None))] if k != 'RELATIVE'))
    print('functions decoded %d, edges %d, targets %d, got slots %d (imports %s), disagreements %d'
          % (len(fn), len(set(edges)), len(set(t for _, t in edges)), len(slots), ','.join(imports), len(bad)))
    for b in bad[:20]:
        print('  ' + b)
    lone = int([r for r in rows if r['counted_callers'] == '1'][0]['target_va'], 16)
    c1 = compare(sorted(set((a, t) for a, t in edges if t != lone)), rows, starts)
    moved = [dict(r) for r in rows]
    moved[0]['target_va'] = hex(int(moved[0]['target_va'], 16) + 1)
    c2 = compare(sorted(set(edges)), moved, starts)
    c3 = compare_got([g for g in gots if g[1] != slots[0]], got_rows)
    print('control drop caller of %s: %s' % (hex(lone), 'detected' if c1 else 'MISSED'))
    print('control move %s by 1: %s' % (rows[0]['target_va'], 'detected' if c2 else 'MISSED'))
    print('control drop got slot %s: %s' % (hex(slots[0]), 'detected' if c3 else 'MISSED'))
    sys.exit(1 if bad or not c1 or not c2 or not c3 else 0)


if __name__ == '__main__':
    main()
