#!/usr/bin/env python3
"""Rebuild `L1Map::insert` with `entry` inlined and compare it with node #115.

Static only: the probe is compiled, never run, and the node is read as bytes. The comparison rules are those of
RE-001-node115-foundation-l1map-insert-calls/rebuild.py, and the options are the same:
  --build DIR   compile with cargo into DIR and take the functions from there instead of from bodies.bin
  --write       refresh records.json and bodies.bin (needs --build)
  --discover    with --build and --write: search the controls and every FDE that no other packet registers
"""
import importlib.util
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    'l1map_insert_calls_rules', HERE.parent/'RE-001-node115-foundation-l1map-insert-calls/rebuild.py')
rules = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rules)
rules.HERE, rules.CRATE = HERE, 'l1map_insert_inlined_probe'
Target, compare = rules.Target, rules.compare
# Windows that RE-001-node115-alt-l1map-insert registers. They are compared here but not counted.
CONTROLS = {start for _, _, windows, _ in rules.shared.insert.LAYOUTS.values() for start in windows}
free_windows = rules.discover


def discover(target, built):
    found = free_windows(target, built)
    for start in sorted(CONTROLS):
        for name in sorted(built):
            try:
                compare(target, start, *built[name])
            except (KeyError, ValueError):
                continue
            found[start] = name
            break
        else:
            print('control not reproduced', hex(start))
    return found


rules.discover = discover


def run(directory=None, search=False):
    report, blob = rules.run(directory, search)
    for record in report['records']:
        record['control'] = record['start'] in CONTROLS
    new = [r for r in report['records'] if not r['control']]
    report['totals'] = dict(functions=len(report['functions']), windows=len(new),
                            bytes=sum(r['end']-r['start'] for r in new),
                            relocation_fields=sum(len(r['relocations']) for r in new),
                            controls=len(report['records'])-len(new))
    report['families'] = {'insert': dict(windows=len(new), bytes=report['totals']['bytes'])}
    return report, blob


def main():
    directory = None
    if '--build' in sys.argv:
        directory = Path(sys.argv[sys.argv.index('--build')+1]).resolve()
        rules.compile_probe(directory)
    report, blob = run(directory, '--discover' in sys.argv)
    text = json.dumps(report, indent=1)+'\n'
    if '--write' in sys.argv and directory:
        (HERE/'records.json').write_text(text, encoding="utf-8")
        (HERE/'bodies.bin').write_bytes(blob)
    elif text != (HERE/'records.json').read_text(encoding="utf-8") or blob != (HERE/'bodies.bin').read_bytes():
        raise ValueError('The packet is stale')
    print(json.dumps(report['totals']))


if __name__ == '__main__':
    main()
