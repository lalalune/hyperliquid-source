#!/usr/bin/env python3
"""Write bindings.tsv: what compiled code shows about the relocation fields of the transport functions of node #115.

  bindings.py OUT [HARNESS...]   build the named harnesses (all without a name) one after the other; keep OUT/<name>.json
  bindings.py OUT --merge        write bindings.tsv from OUT/*.json, the best proof for each field

harnesses.py lists the builds; those of the RE-006 series are added here. Every build is offline (rustc 1.95.0). Nothing
built here is run, except the unit tests that the replay of the greeting packet runs itself. bind.py explains the proofs.
A finished harness is not built again.
"""
import csv
import importlib.util
import json
import os
from pathlib import Path
import shutil
import sys
import time
from collections import Counter

HERE = Path(__file__).resolve().parent
WI = HERE.parent
LIST = WI / 'RE-012-i3911-transport-identity-closure/functions.tsv'
COLUMNS = 'function field via dest name proof build'.split()


def load(path, name):
    sys.path.insert(0, str(path.parent))
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    sys.path.pop(0)
    return module


def forget(before):
    """Packets use the same names for different modules, so none may find the module of another."""
    for name in set(sys.modules) - before:
        if '.' not in name:
            del sys.modules[name]


def known():
    own = load(HERE / 'harnesses.py', 'binding_harnesses')
    found = dict(own.HARNESSES)
    for path in sorted(WI.glob('RE-006-node115-transport-4of4*/verify.py')) + \
            [WI / 'RE-006-node115-transport-unwind-closure-dec24/verify.py']:
        before = set(sys.modules)
        try:
            module = load(path, 'earlier_' + path.parent.name.replace('-', '_'))
        except (Exception, SystemExit) as error:  # a packet without harnesses may need arguments or other inputs
            print(f'{path.parent.name}: not used ({type(error).__name__}: {str(error)[:80]})')
            continue
        finally:
            forget(before)
        for name, make in getattr(module, 'HARNESSES', {}).items():
            found.setdefault(name, own.elves(make[0] if isinstance(make, tuple) else make))
    return found


def build(names, out):
    bind = load(HERE / 'bind.py', 'bind')
    with LIST.open() as f:
        starts = [int(r['start'], 16) for r in csv.DictReader(f, delimiter='\t')]
    image, library, failed, makers = bind.Image(), bind.placer.library(), [], known()
    for name in names or makers:
        kept, top = out / f'{name}.json', out / f'{name}-build'
        if kept.exists():
            continue
        shutil.rmtree(top, ignore_errors=True)
        (top / 'home').mkdir(parents=True)
        (top / 'out').mkdir()
        began, modules = time.time(), set(sys.modules)
        try:
            folders = makers[name](top / 'out', bind.data.closure.environment(top / 'home'))
            paths = sorted({p for f in folders for p in Path(f).rglob('*.o') if 'no-opt' not in p.name})
            rows = bind.bind(image, bind.placer.Build([p.read_bytes() for p in paths], library), starts)
            kept.write_text(json.dumps({hex(k): r for k, r in sorted(rows.items())}, sort_keys=True))
            print(name, f'{time.time() - began:.0f} s,', len(rows), 'functions,',
                  dict(Counter(r['proof'] or 'none' for x in rows.values() for r in x)), flush=True)
        except Exception as error:  # reported and counted; the others still run
            failed.append(name)
            print(name, 'FAILED:', type(error).__name__, str(error)[-300:].replace('\n', ' '), flush=True)
        finally:
            shutil.rmtree(top, ignore_errors=True)
            forget(modules)
    print(len(list(out.glob('*.json'))), 'harnesses done,', len(failed), 'failed:', ' '.join(failed) or '-')


def merge(out):
    """For each function the build that proves most fields; other builds only fill what that one leaves open."""
    built, best = {}, {}
    for path in sorted(out.glob('*.json')):
        for start, rows in json.loads(path.read_text()).items():
            built.setdefault(start, []).append((-sum(bool(r['proof']) for r in rows), path.stem, rows))
    for start, choices in built.items():
        for _, name, rows in sorted(choices, key=lambda c: c[:2]):
            for r in rows:
                key = int(start, 16), r['field']
                if r['proof'] != 'self' and (key not in best or r['proof'] and not best[key]['proof']):
                    dest = str(int(r['dest']) + r['addend']) if r['proof'] == 'tls' else r['dest']  # the stored word
                    best[key] = dict(r, function=start, dest=dest, build=name, name=r['name'].replace('\t', ' ')[:200])
    lines = ['\t'.join(COLUMNS)] + ['\t'.join(str(r[c]) for c in COLUMNS) for _, r in sorted(best.items())]
    (HERE / 'bindings.tsv').write_text('\n'.join(lines) + '\n')
    print(len(best), 'fields:', dict(Counter(r['proof'] or 'none' for r in best.values())))


if __name__ == '__main__':
    if len(sys.argv) < 2 or sys.argv[1].startswith('-'):
        sys.exit(__doc__)
    folder = Path(sys.argv[1]).resolve()
    folder.mkdir(parents=True, exist_ok=True)
    os.environ['CARGO_NET_OFFLINE'] = 'true'
    merge(folder) if sys.argv[2:] == ['--merge'] else build(sys.argv[2:], folder)
