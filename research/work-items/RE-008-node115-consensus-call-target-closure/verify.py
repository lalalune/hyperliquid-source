"""Independent check of targets.tsv: decode every counted consensus function with GNU objdump (not capstone).

Adapted from RE-012-node115-node-runtime-call-target-closure/verify.py. For each function of counted.tsv objdump disassembles exactly its FDE extent. Direct calls, direct
jumps whose target leaves the function, and RIP-relative lea operands are collected; a target counts when it is a
function start in RE-001 owners.tsv.gz. The resulting target set, the counted-caller count of every target and each
target size must equal targets.tsv. The class column is recomputed from the current registry.
Negative controls: dropping one counted function from the caller set, and moving one target by one byte, must each
be detected.
Usage: python3 verify.py   (exit status 0 when everything agrees)
"""
import collections, csv, gzip, json, re, subprocess, sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
ELF = ROOT / 'artifacts/node/115/hl-node'
OWNERS = ROOT / 'research/work-items/RE-001-node115-function-owners/owners.tsv.gz'
COUNTED = PACKET / 'counted.tsv'
BR = re.compile(r'^\s*([0-9a-f]+):\s+(call|j[a-z]+)\s+([0-9a-f]+) <')
LEA = re.compile(r'^\s*([0-9a-f]+):\s+lea\s+[-0-9a-fx]+\(%rip\),%[a-z0-9]+\s+# ([0-9a-f]+)')


def edges(fn, starts):
    out = []
    for a, e in fn:
        txt = subprocess.run(['objdump', '-d', '--no-show-raw-insn', '--start-address=%#x' % a,
                              '--stop-address=%#x' % e, str(ELF)], capture_output=True, text=True, check=True).stdout
        for line in txt.splitlines():
            m = BR.match(line)
            if m:
                to = int(m.group(3), 16)
                if m.group(2) == 'call' or not a <= to < e:
                    if to in starts and to != a:
                        out.append((a, to))
                continue
            m = LEA.match(line)
            if m:
                to = int(m.group(2), 16)
                if to in starts and to != a:
                    out.append((a, to))
    return out


def compare(edge_list, rows, starts):
    callers = collections.defaultdict(set)
    for a, t in edge_list:
        callers[t].add(a)
    bad = []
    listed = {int(r['target_va'], 16): r for r in rows}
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


def main():
    starts = {}
    for line in gzip.open(OWNERS, 'rt').read().splitlines()[1:]:
        c = line.split('\t')
        starts[int(c[0], 16)] = int(c[1], 16)
    inv = list(csv.DictReader(COUNTED.open(), delimiter='\t'))
    counted = {int(r['start'], 16) for r in inv}
    fn = sorted((int(r['start'], 16), int(r['end'], 16)) for r in inv)
    bad_extent = [hex(a) for a, e in fn if starts.get(a) != e]
    rows = list(csv.DictReader((PACKET / 'targets.tsv').open(), delimiter='\t'))
    e = edges(fn, starts)
    bad = compare(e, rows, starts) + ['counted extent is not an FDE extent: ' + x for x in bad_extent]
    index = json.loads((ROOT / 'research/byte-windows.json').read_text())
    win = {w['start']: w for p in ['research/byte-windows.json'] + index['shards']
           for w in json.loads((ROOT / p).read_text())['windows'] if w['target'] == 'node115'}
    drift = 0
    for r in rows:
        t = int(r['target_va'], 16)
        cls = 'counted' if t in counted else 'registered' if t in win else 'unregistered'
        drift += cls != r['class']
    print('functions decoded %d, call/jump/lea sites %d, targets %d, disagreements %d, class drift since written %d'
          % (len(fn), len(e), len(set(t for _, t in e)), len(bad), drift))
    for b in bad[:20]:
        print('  ' + b)
    caller_rows = [r for r in rows if int(r['counted_callers']) == 1]
    lone = int(caller_rows[0]['target_va'], 16)
    cut = [(a, t) for a, t in e if t != lone]
    c1 = compare(cut, rows, starts)
    moved = [dict(r) for r in rows]
    moved[0]['target_va'] = hex(int(moved[0]['target_va'], 16) + 1)
    c2 = compare(e, moved, starts)
    print('control drop caller of %s: %s' % (hex(lone), 'detected' if c1 else 'MISSED'))
    print('control move %s by 1: %s' % (rows[0]['target_va'], 'detected' if c2 else 'MISSED'))
    sys.exit(1 if bad or not c1 or not c2 else 0)


if __name__ == '__main__':
    main()
