#!/usr/bin/env python3
"""Build harness crates of this repository offline and collect the node data that their functions own.

  rebuild.py INDEX...   the crates on those lines of harnesses.tsv: each is built twice, each time with a new empty
                        CARGO_HOME and target directory, and must give the same objects. Result: WORK/INDEX.json.

Different indexes are independent and can run side by side. Nothing that is built is executed.
"""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys

from match import HERE, ROOT, Matcher, Node, unwind

WORK = ROOT / 'work' / 'elf-data-core-dec24-w1'
TRIPLE = 'x86_64-unknown-linux-gnu'
# Cargo hashes the absolute path of path dependencies into crate names, and rustc orders codegen units by name.
# Every checkout therefore builds through this one path, a link to the repository.
FIXED = Path('/tmp/node115-elf-data-core')
FLAGS = '-C save-temps --cap-lints allow -C linker=/usr/bin/true'


def sha(data):
    return hashlib.sha256(data).hexdigest()


def harnesses():
    """(crate, codegen units or '-' for the units of its profile) per line."""
    return [tuple(line.split('\t')[1:]) for line in (HERE / 'harnesses.tsv').read_text().splitlines()[1:]]


def fixed():
    """The fixed path; refuses to replace a link to another checkout."""
    if not FIXED.is_symlink():
        try:
            FIXED.symlink_to(ROOT)
        except FileExistsError:
            pass
    unwind.require(FIXED.resolve() == ROOT, f'{FIXED} belongs to another checkout; remove it first')
    return FIXED


def build(crate, units, slot):
    """Objects of one offline release build with an empty CARGO_HOME, by digest."""
    unwind.require('registry+' not in (ROOT / crate / 'Cargo.lock').read_text(), f'{crate}: registry dependency')
    base = WORK / 'build' / str(slot)
    shutil.rmtree(base, ignore_errors=True)
    (base / 'home').mkdir(parents=True)
    env = dict(os.environ, CARGO_HOME=str(base / 'home'), CARGO_TARGET_DIR=str(base / 't'), CARGO_INCREMENTAL='0',
               CARGO_BUILD_JOBS=os.environ.get('JOBS', '3'), RUSTFLAGS=FLAGS)
    if units != '-':
        env['CARGO_PROFILE_RELEASE_CODEGEN_UNITS'] = units
    run = subprocess.run(['nice', 'cargo', '+1.95.0', 'build', '--release', '--offline', '--locked', '--target', TRIPLE,
                          '--manifest-path', str(fixed() / crate / 'Cargo.toml')], cwd=ROOT / crate, env=env, capture_output=True, text=True, timeout=1800)
    unwind.require(run.returncode == 0, f'{crate}: {run.stderr[-600:]}')
    blobs = {}
    for path in (base / 't').rglob('*.o'):
        blob = path.read_bytes()
        if blob[:4] == b'\x7fELF' and struct.unpack_from('<HH', blob, 16) == (1, 62):
            blobs[sha(blob)] = blob
    shutil.rmtree(base)
    return blobs


def job(index, node):
    crate, units = harnesses()[index]
    with ThreadPoolExecutor(2) as pool:
        first, second = pool.map(lambda n: build(crate, units, f'{index}.{n}'), (1, 2))
    unwind.require(first.keys() == second.keys(), f'{crate}: the two builds differ')
    keep = WORK / 'objects' / str(index)
    shutil.rmtree(keep, ignore_errors=True)
    keep.mkdir(parents=True)
    for name, blob in first.items():
        (keep / name).write_bytes(blob)
    match(index, node, first)


def match(index, node, first):
    crate, units = harnesses()[index]
    got = Matcher(node, [first[k] for k in sorted(first)]).run()
    doc = dict(crate=crate, units=units, objects=len(first), objects_sha256=sha('\n'.join(sorted(first)).encode()),
               bound=len(got.bound), call_fields=got.calls,
               found=[[address, kind, blob.hex(), function, field, extra]
                      for (address, _), (kind, blob, function, field, extra) in sorted(got.found.items())])
    WORK.mkdir(parents=True, exist_ok=True)
    (WORK / f'{index}.json').write_text(json.dumps(doc) + '\n')
    print(f'{index} {crate} ({units}): two equal builds, {len(first)} objects, {len(got.bound)} functions bound, '
          f'{len(got.found)} data ranges, {sum(size for _, size in got.found)} bytes', flush=True)


if __name__ == '__main__':
    NODE = Node()
    for number in sys.argv[1:]:
        job(int(number), NODE)
