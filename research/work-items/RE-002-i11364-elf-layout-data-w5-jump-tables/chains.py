#!/usr/bin/env python3
"""RE-002 #11364 elf-layout-data w5: build the crates behind replaced consumer windows.

MIT. extract.py takes a consumer's packet from the path its .text window's source names. A
relocation-replacement packet (placed.bin, no crate and no recipe naming one) hides the packet
that compiled the body. This driver follows the consumer window's prior_candidate chain. When
packet_crates() of the window's own packet is empty, it takes the first packet of the chain that
has crates. Then it builds those crates with extract.py's unchanged Matcher and compare.build, in
order of table-like bytes. Output goes to work/jt-data/extract-chains/, one JSON per crate in
extract.py's format, for register.py (W5_EXTRACT=...).

  chains.py          plan: packets reached through the chains
  chains.py --run    build them (W5_BUILD names the target folder; STOP in work/jt-data ends the run)
"""
import argparse
from collections import defaultdict
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import sys
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location('w5_extract', HERE / 'extract.py')
X = importlib.util.module_from_spec(spec)
spec.loader.exec_module(X)
OUT = X.DATA / 'extract-chains'


def chain(window):
    """Packets named by a window's source path, then by each prior_candidate's source path."""
    out = []
    while window:
        match = re.search('research/work-items/([^/]+)', (window.get('source') or {}).get('path') or '')
        if match:
            out.append(match[1])
        window = window.get('prior_candidate')
    return out


def plan(target):
    todo, _ = X.plan(target)
    windows = {w['start']: w for w in X.registry('research/byte-windows.json', 'windows') if w.get('target') == 'node115'}
    crates = {}
    def of(packet):
        if packet not in crates:
            crates[packet] = [str(c.relative_to(ROOT)) for c in X.packet_crates(packet)]
        return crates[packet]
    moved = {}
    for start, (size, packet, estimate) in todo.items():
        if of(packet):
            continue
        alt = [p for p in chain(windows.get(start)) if p != packet and of(p)]
        if alt:
            moved[start] = (size, alt[0], estimate)
    by_packet = defaultdict(list)
    for start, (_, packet, estimate) in moved.items():
        by_packet[packet].append(estimate)
    rows = sorted(((sum(e), len(e), p, of(p)) for p, e in by_packet.items()), key=lambda r: (-r[0], -r[1], r[2]))
    return {**todo, **moved}, rows


def run(target, todo, rows):
    OUT.mkdir(parents=True, exist_ok=True)
    found = set()
    for path in OUT.glob('*.json'):
        found |= {r['start'] for r in json.loads(path.read_text())['records']}
    X.compare.WORK = X.DATA / os.environ.get('W5_BUILD', 'build')
    for _, _, packet, crate_list in rows:
        for crate in crate_list:
            path = OUT / (crate.replace('/', '__') + '.json')
            if path.exists():
                continue
            if (X.DATA / 'STOP').exists():
                return
            matcher, t0 = X.Matcher(target, todo, found), time.time()
            try:
                result = X.compare.build(matcher, ROOT / crate, X.w3.extract.JOBS)
            except Exception as error:  # a failed build is recorded and tried again next run
                result = dict(harness=crate, note=f'{type(error).__name__}: {error}'[:160])
            if X.w3.extract.size_of(X.compare.WORK / 'target') > X.w3.extract.CAP:
                shutil.rmtree(X.compare.WORK / 'target', ignore_errors=True)
            found |= matcher.rows.keys()
            doc = dict(result, packet=packet, found=len(matcher.rows), seconds=round(time.time() - t0),
                       records=[matcher.rows[s] for s in sorted(matcher.rows)])
            line = json.dumps({k: v for k, v in doc.items() if k != 'records'})
            if result.get('note') and not matcher.rows:
                print(line, '(not kept)', flush=True)
                continue
            path.write_text(json.dumps(doc) + '\n')
            print(line, flush=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--run', action='store_true')
    args = ap.parse_args()
    target = X.unwind.load_target()
    todo, rows = plan(target)
    print(f'{sum(r[1] for r in rows)} consumers reach {len(rows)} packets with crates through prior_candidate '
          f'chains, {sum(r[0] for r in rows)} table-like bytes')
    for r in rows[:15]:
        print(r[0], r[1], r[2], len(r[3]))
    if args.run:
        run(target, todo, rows)


if __name__ == '__main__':
    main()
