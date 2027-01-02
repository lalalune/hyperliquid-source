#!/usr/bin/env python3
"""Rebuild committed harnesses offline and keep the compiled bytes of every equal data object.

The rules are the ones of RE-002-node115-data-objects: build.py builds, compare.py pairs functions and
walks relocations. This file only adds two things. It accepts the build recipe of a packet that has its own
(`compile_probe`), and it keeps the compiled content of an equal object, so the object can be registered.
Nothing is fetched and nothing is run except the compiler and build scripts of the locked crates.

  rerun.py [builds.txt]     one build per line; results in work/dobj/captures/<tag>.pickle
"""
import importlib.util
import json
import os
from pathlib import Path
import pickle
import re
import shutil
import struct
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-002-node115-data-objects'))
os.environ['CARGO_NET_OFFLINE'] = 'true'
os.environ.setdefault('CARGO_BIN', shutil.which('cargo') or 'cargo')

import build        # noqa: E402
import compare      # noqa: E402
import objects      # noqa: E402
import scan         # noqa: E402

OUT = build.WORK / 'captures'


class Capture(compare.Comparer):
    """Comparer that also keeps, for each equal range, the compiled bytes as a linker would place them."""

    def __init__(self, target, tag):
        super().__init__(target, tag)
        self.content = {}     # (va, size) -> (section name, bytes, [(offset, node target)], [open relocation types])

    def data(self, obj, sec, offset, va, ctx):
        verdict = super().data(obj, sec, offset, va, ctx)
        if verdict != compare.EQUAL:
            return verdict
        name, typ, flags, _, size, ent, _ = obj.secs[sec]
        if typ == 8:
            return verdict
        body = obj.body(sec)
        if flags & objects.MERGE and flags & objects.STRINGS:
            lo, hi = offset, body.index(b'\0', offset) + 1
        elif flags & objects.MERGE:
            lo = offset - offset % ent
            hi = lo + ent
        else:
            lo, hi = 0, size
        base = va - offset
        key = (base + lo, hi - lo)
        if key in self.content or hi <= lo:
            return verdict
        image, links = bytearray(body[lo:hi]), []
        for off, kind, sym, add in obj.rela(sec):
            if not lo <= off < hi:
                continue
            if kind == 1:            # RELATIVE slot: zero in the file, the node's .rela.dyn has the address
                image[off - lo:off - lo + 8] = bytes(8)
                links.append((off - lo, self.t.rel[base + off][2]))
            elif kind == 2:          # S + A - P with S placed by the paired function
                home, s = self.resolve(obj, sym)
                struct.pack_into('<i', image, off - lo, ctx[2] + s[4] + add - (base + off))
            else:
                return verdict
        self.content[key] = (name, bytes(image), links)
        return verdict


def digests():
    path = scan.CACHE / 'compare'
    return {p.stem for p in sorted(path.glob('*.pickle'))}


def capture(tag, paths, target):
    c = Capture(target, tag)
    for obj in objects.load(paths):
        c.add(obj)
    paired = c.run()
    kept = {k: v for k, v in c.content.items() if c.ranges.get(k, ('',))[0] == compare.EQUAL}
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / f'{tag}.pickle').write_bytes(pickle.dumps(
        {'tag': tag, 'content': kept, 'ranges': c.ranges, 'functions': c.functions}))
    return f'objects {len(c.objs)} paired {paired} node functions {len(c.functions)} equal ranges {len(kept)} bytes {sum(k[1] for k in kept)}'


def cargo(manifest, tag):
    """build.build without its own comparison pass."""
    run = subprocess.run

    def patched(argv, **kw):
        if len(argv) > 1 and str(argv[1]).endswith('compare.py'):
            return subprocess.CompletedProcess(argv, 0, 'built', '')
        return run(argv, **kw)
    build.subprocess.run = patched
    try:
        text = build.build(manifest, tag, keep=True)
    finally:
        build.subprocess.run = run
    deps = build.WORK / tag / build.TRIPLE / 'release/deps'
    if not text.endswith('built'):
        raise RuntimeError(text)
    return [deps]


def probe(packet, tag):
    """A packet with its own recipe: rebuild.py defines compile_probe(directory) or build(directory, layouts)."""
    path = scan.ROOT / 'research/work-items' / packet / 'rebuild.py'
    spec = importlib.util.spec_from_file_location('probe_' + re.sub(r'\W', '_', packet), path)
    module = importlib.util.module_from_spec(spec)
    old = list(sys.path)
    spec.loader.exec_module(module)
    directory = build.WORK / tag
    directory.mkdir(parents=True, exist_ok=True)
    if hasattr(module, 'compile_probe'):
        module.compile_probe(directory)
    else:
        module.build(directory, json.loads((path.parent / 'layouts.json').read_text()))
    sys.path[:] = old
    return [directory]


def script(packet, tag):
    """RE-001-ring-rows-3884c80/build.sh writes to work/<name>."""
    subprocess.run(['bash', f'research/work-items/{packet}/build.sh', f'dobj/{tag}'], cwd=scan.ROOT, check=True)
    return [build.WORK / tag]


def main():
    build.WORK.mkdir(parents=True, exist_ok=True)
    target = None
    for line in Path(sys.argv[1] if len(sys.argv) > 1 else HERE / 'builds.txt').read_text().splitlines():
        kind, item = line.split()
        tag = re.sub(r'^RE-\d+-', '', '-'.join(Path(item).parts[2:-1])) if kind == 'cargo' else re.sub(r'^RE-\d+-', '', item)
        if (OUT / f'{tag}.pickle').exists():
            continue
        start = time.time()
        try:
            paths = {'cargo': cargo, 'probe': probe, 'script': script}[kind](item, tag)
            took = time.time() - start
            target = target or compare.Target(scan.Node())
            text = capture(tag, paths, target)
            target.index.clear()
            text = f'build {took:.0f}s {text}'
        except Exception as error:     # a harness whose crates are not cached is reported, not fetched
            text = f'FAILED {type(error).__name__}: {str(error)[-300:]!r}'
        shutil.rmtree(build.WORK / tag, ignore_errors=True)
        print(tag, text, f'total {time.time() - start:.0f}s', flush=True)


if __name__ == '__main__':
    main()
