#!/usr/bin/env python3
"""RE-002 #11364 elf-layout-data w3 wave 4: build the crates behind replaced .text windows.

MIT. extract.py binds an open function to the packet whose path the .text window's source names. A
relocation-replacement packet (placed.bin, no crate) hides the packet that compiled the body. This
driver follows each open function's window through its prior_candidate chain. It takes the first
packet there that has crates, when the window's own packet has none. Then it builds those crates
with extract.py's unchanged Matcher and compare.build, in order of open FDE bytes, and matches
against every open function. Output goes to work/unwind-data/w9-extract/, one JSON per crate in
extract.py's format, for register.py (W3_EXTRACT=...).

  chains.py          plan: packets reached through the chains, by open FDE bytes
  chains.py --run    build them (STOP file in the output folder ends the run)
"""
import argparse
from collections import Counter
import importlib.util
import json
from pathlib import Path
import re
import shutil
import sys
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location('w3_extract', HERE / 'extract.py')
X = importlib.util.module_from_spec(spec)
spec.loader.exec_module(X)
OUT = ROOT / 'work/unwind-data/w9-extract'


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
    todo = X.open_functions(target)
    windows = {w['start']: w for w in X.registry('research/byte-windows.json', 'windows') if w.get('target') == 'node115'}
    has = {}
    def crated(packet):
        if packet not in has:
            has[packet] = bool(X.crates(packet))
        return has[packet]
    size, count = Counter(), Counter()
    for start, packet in todo.items():
        if crated(packet):
            continue
        alt = [p for p in chain(windows.get(start)) if p != packet and crated(p)]
        if alt:
            size[alt[0]] += X.compare.record_bytes(target, start)[0]
            count[alt[0]] += 1
    return todo, [(b, count[p], p) for p, b in size.most_common()]


def run(target, todo, rows):
    OUT.mkdir(parents=True, exist_ok=True)
    found = set()
    for path in OUT.glob('*.json'):
        found |= {r['start'] for r in json.loads(path.read_text())['records']}
    for _, _, packet in rows:
        for crate in X.crates(packet):
            crate = str(crate.relative_to(ROOT))
            path = OUT / (X.extract.slug(crate) + '.json')
            if path.exists():
                continue
            if (OUT / 'STOP').exists():
                return
            matcher, t0 = X.Matcher(target, todo, found), time.time()
            try:
                result = X.compare.build(matcher, ROOT / crate, X.extract.JOBS)
            except Exception as error:  # a failed build is recorded and tried again next run
                result = dict(harness=crate, note=f'{type(error).__name__}: {error}'[:160])
            if X.extract.size_of(X.compare.WORK / 'target') > X.extract.CAP:
                shutil.rmtree(X.compare.WORK / 'target', ignore_errors=True)
            found |= matcher.rows.keys()
            doc = dict(result, packet=packet, found=len(matcher.rows), seconds=round(time.time() - t0),
                       records=[matcher.rows[s] for s in sorted(matcher.rows)])
            print(json.dumps({k: v for k, v in doc.items() if k != 'records'}, sort_keys=True), flush=True)
            if result.get('note') and not matcher.rows:
                continue
            path.write_text(json.dumps(doc, sort_keys=True) + '\n')


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--run', action='store_true')
    args = ap.parse_args()
    target = X.unwind.load_target()
    todo, rows = plan(target)
    print(f'{sum(r[1] for r in rows)} open functions reach {len(rows)} packets with crates through prior_candidate chains')
    for b, n, p in rows[:20]:
        print(b, n, p)
    if args.run:
        run(target, todo, rows)


if __name__ == '__main__':
    main()
