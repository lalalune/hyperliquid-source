#!/usr/bin/env python3
"""Build harness crates of this repository offline and collect the node data that their functions own.

  rebuild.py INDEX...          the crates on those lines of harnesses.tsv: each is built twice, each time with a new empty
                               CARGO_HOME and target directory, and must give the same objects. Result: WORK/INDEX.json
  rebuild.py --match INDEX...  match the objects of earlier builds again

Different indexes are independent and can run side by side. Nothing that is built is executed.
"""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
import re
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


def digest(blob):
    """Digest of an object: name, type, flags and bytes of every section except .debug_* and their relocations.

    C objects of build scripts name the target directory in .debug_line_str, and the assembler orders the strings by
    their contents. The two builds of a harness run in different directories, so those sections differ; nothing here reads them.
    """
    table = struct.unpack_from('<Q', blob, 40)[0]
    count, names = struct.unpack_from('<HH', blob, 60)
    heads = [struct.unpack_from('<IIQQQQIIQQ', blob, table + 64 * k) for k in range(count or struct.unpack_from('<Q', blob, table + 32)[0])]
    base = heads[names if names != 0xffff else heads[0][6]][4]
    total = hashlib.sha256()
    for head in heads:
        name = blob[base + head[0]:blob.index(0, base + head[0])]
        if name.startswith((b'.debug_', b'.rela.debug_')):
            continue
        data = b'' if head[1] == 8 else blob[head[4]:head[4] + head[5]]
        total.update(name + struct.pack('<BIQQ', 0, head[1], head[2], head[5]) + data)
    return total.hexdigest()


def harnesses():
    """(crate or .rs file, build) per line; a build is UNITS[@FEATURE,...]: '-' keeps the units of the profile, and the
    feature no-default turns the default features off. PACKAGE=N in that list sets the units of one package."""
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
    if crate.endswith('.rs'):
        return build_source(crate, units, slot)
    unwind.require('registry+' not in (ROOT / crate / 'Cargo.lock').read_text(), f'{crate}: registry dependency')
    base = WORK / 'build' / str(slot)
    shutil.rmtree(base, ignore_errors=True)
    (base / 'home').mkdir(parents=True)
    env = dict(os.environ, CARGO_HOME=str(base / 'home'), CARGO_TARGET_DIR=str(base / 't'), CARGO_INCREMENTAL='0',
               CARGO_BUILD_JOBS=os.environ.get('JOBS', '3'), RUSTFLAGS=FLAGS)
    units, _, features = units.partition('@')
    if units != '-':
        env['CARGO_PROFILE_RELEASE_CODEGEN_UNITS'] = units
    names = [f for f in features.split(',') if f and f != 'no-default' and '=' not in f]
    packages = [f.split('=') for f in features.split(',') if '=' in f]
    options = ['--no-default-features'] * ('no-default' in features.split(',')) + ['--features', ','.join(names)] * bool(names)
    for name, count in packages:
        options += ['--config', f'profile.release.package.{name}.codegen-units={int(count)}']
    run = subprocess.run(['nice', 'cargo', '+1.95.0', 'build', '--release', '--offline', '--locked', '--target', TRIPLE,
                          '--manifest-path', str(fixed() / crate / 'Cargo.toml'), *options], cwd=ROOT / crate, env=env, capture_output=True, text=True, timeout=1800)
    unwind.require(run.returncode == 0, f'{crate}: {run.stderr[-600:]}')
    return collected(base)


def collected(base):
    """Relocatable x86-64 objects below a build directory, by digest; the directory is removed."""
    blobs = {}
    for path in (base / 't').rglob('*.o'):
        blob = path.read_bytes()
        if blob[:4] == b'\x7fELF' and struct.unpack_from('<HH', blob, 16) == (1, 62):
            blobs[digest(blob)] = blob
    shutil.rmtree(base)
    return blobs


def build_source(source, units, slot):
    """Objects of one source file that needs only the standard library: a program with ThinLTO, or a library."""
    base = WORK / 'build' / str(slot)
    shutil.rmtree(base, ignore_errors=True)
    (base / 't').mkdir(parents=True)
    text = (ROOT / source).read_text()
    program = re.search(r'^\s*(?:pub )?fn main\s*\(', text, re.M) or '#![no_main]' in text
    kind = ['--crate-type=bin', '-Clto=thin', '-Clinker=/usr/bin/true'] if program else ['--crate-type=lib', '--emit=obj']
    run = subprocess.run(['nice', 'rustc', '+1.95.0', '--edition=2021', '--crate-name', 'probe', '--target', TRIPLE, '-Copt-level=3',
                          '-Coverflow-checks=yes', f'-Ccodegen-units={int(units)}', '--cap-lints=allow', '-Csave-temps', *kind,
                          '--out-dir', str(base / 't'), source], cwd=fixed(), capture_output=True, text=True, timeout=600)
    unwind.require(run.returncode == 0, f'{source}: {run.stderr[-600:]}')
    return collected(base)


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


def again(index, node):
    """Match the objects that an earlier job kept; for changes of match.py."""
    keep = WORK / 'objects' / str(index)
    match(index, node, {digest(blob): blob for blob in map(Path.read_bytes, sorted(keep.iterdir()))})


if __name__ == '__main__':
    NODE = Node()
    ACTION, NUMBERS = (again, sys.argv[2:]) if sys.argv[1] == '--match' else (job, sys.argv[1:])
    for number in NUMBERS:
        ACTION(int(number), NODE)
