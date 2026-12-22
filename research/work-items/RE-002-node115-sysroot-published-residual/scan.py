#!/usr/bin/env python3
"""Which node 115 functions equal a function of the published Rust 1.95.0 x86_64 sysroot, and are they all registered?

Static only: rlib members are read as ELF objects and the node is read as bytes. Nothing is executed.
  (no flag)   check hits.tsv and summary.json against the live registry (no toolchain needed)
  --scan      rebuild hits.tsv and summary.json from the sysroot of rustc +1.95.0 (needs that toolchain and ar)

A node function counts as a hit when one complete .eh_frame FDE has the length of a defined FUNC symbol of a sysroot
object and every byte is equal except the 4-byte fields that the object relocates. Bodies whose relocated bytes are
half or more of the function are skipped. Each hit names the first rlib in sorted order that gives it.
"""
import collections
import hashlib
import importlib.util
import json
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location('l1map_insert', ROOT/'research/work-items/RE-001-node115-alt-l1map-insert/rebuild.py')
ins = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ins)
CRATES = {'liballoc': 'rust-alloc', 'libcore': 'rust-core', 'libstd': 'rust-std', 'libcompiler_builtins': 'compiler-builtins'}


def registry():
    out = []
    for path in [ROOT/'research/byte-windows.json', *sorted((ROOT/'research/byte-windows').glob('*.json'))]:
        out += [w for w in json.loads(path.read_text()).get('windows', []) if w.get('target') == 'node115']
    return out


def crate(rlib):
    return rlib.rsplit('-', 1)[0]


def scan():
    sysroot = subprocess.check_output(['rustc', '+1.95.0', '--print', 'sysroot'], text=True).strip()
    lib = Path(sysroot)/'lib/rustlib/x86_64-unknown-linux-gnu/lib'
    target = ins.Target()
    by = collections.defaultdict(list)
    for start, record in target.fdes.items():
        by[record['end']-start].append(start)
    hits, objects, rlibs = {}, 0, []
    with tempfile.TemporaryDirectory() as tmp:
        for rlib in sorted(lib.glob('*.rlib')):
            rlibs.append({'rlib': rlib.name, 'sha256': hashlib.sha256(rlib.read_bytes()).hexdigest()})
            out = Path(tmp)/rlib.stem
            out.mkdir()
            subprocess.run(['ar', 'x', str(rlib)], cwd=out, check=True)
            for path in sorted(out.glob('*.o')):
                if path.read_bytes()[:4] != b'\x7fELF':
                    continue
                objects += 1
                obj = ins.Object(path)
                for name, kind, section, value, size in obj.symbols:
                    if kind != 2 or not section or size < 8 or size not in by:
                        continue
                    code = obj.content(section)[value:value+size]
                    mask = {i for a, *_ in obj.relocations(section) if value <= a < value+size for i in range(a-value, a-value+4)}
                    if len(mask)*2 > len(code):
                        continue
                    for start in by[size]:
                        if start in hits:
                            continue
                        body = target.read(start, size)
                        if all(x == y or i in mask for i, (x, y) in enumerate(zip(code, body))):
                            hits[start] = (size, crate(rlib.stem), name)
    rows = [(f'{a:#x}', s, c, n) for a, (s, c, n) in sorted(hits.items())]
    (HERE/'hits.tsv').write_text('start\tbytes\trlib\tsymbol\n'+''.join('\t'.join(map(str, r))+'\n' for r in rows))
    summary = {'rlibs': rlibs, 'objects': objects, 'hits': len(rows), 'hit_bytes': sum(r[1] for r in rows),
               'by_rlib': dict(sorted(collections.Counter(r[2] for r in rows).items()))}
    (HERE/'summary.json').write_text(json.dumps(summary, indent=1)+'\n')


def check():
    rows = [l.split('\t') for l in (HERE/'hits.tsv').read_text().splitlines()[1:]]
    summary = json.loads((HERE/'summary.json').read_text())
    assert len(rows) == summary['hits'] and sum(int(r[1]) for r in rows) == summary['hit_bytes']
    windows = sorted(((int(w['start']), int(w['end']), w) for w in registry()), key=lambda x: x[:2])
    starts = [w[0] for w in windows]
    import bisect
    uncovered, tags = [], collections.Counter()
    for start, size, rlib, _ in rows:
        a, z = int(start, 16), int(size)
        i = bisect.bisect_right(starts, a)-1
        if i < 0 or not (windows[i][0] <= a and a+z <= windows[i][1]):
            uncovered.append(start)
            continue
        w = windows[i][2]
        tags[(rlib, w.get('dependency') or w.get('component'))] += 1
    print(json.dumps({'hits': len(rows), 'hit_bytes': summary['hit_bytes'], 'uncovered': uncovered,
                      'rlib_vs_tag': {f'{r} -> {t}': n for (r, t), n in sorted(tags.items())}}, indent=1))
    return uncovered


if __name__ == '__main__':
    if '--scan' in sys.argv:
        scan()
    sys.exit(1 if check() else 0)
