#!/usr/bin/env python3
"""Rebuild committed harnesses with the crate releases of node #115 and compare their data objects again.

    rebuild.py TAG...            build the harness as committed (baseline) and with its variant from variants.json
    rebuild.py --lock TAG...     regenerate variants/TAG/Cargo.lock (cargo update --precise; needs the crates.io index)

Linux x86-64 only, from the repository root of a scratch checkout. The harness's Cargo.toml and Cargo.lock are
swapped for the variant's during the build and restored afterwards; nothing else of the owning packet changes.
Objects are compiled with -C save-temps and a no-op linker, as ../RE-002-node115-data-objects/build.py does, and
../RE-002-node115-data-objects/compare.py writes work/RE-002-node115-data-objects/compare/<tag>.pickle.
Nothing is linked or executed.
"""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
DOBJ = ROOT / 'research/work-items/RE-002-node115-data-objects'
sys.path.insert(0, str(DOBJ))
import scan  # noqa: E402

TRIPLE = 'x86_64-unknown-linux-gnu'
CARGO = os.environ.get('CARGO_BIN', 'cargo')
WORK = ROOT / 'work/dloc'
HL = '/home/ubuntu/hl/code_Mainnet/'
JOBS = os.environ.get('DLOC_JOBS', '4')
VARIANTS = json.loads((HERE / 'variants.json').read_text(encoding="utf-8"))


def directories():
    data = scan.NODE.read_bytes()
    return {m.decode() for m in re.findall(re.escape(HL.encode()) + rb'z_vendor/([\w.+-]+)/', data)}


def tools():
    WORK.mkdir(parents=True, exist_ok=True)
    cc = WORK / 'cc-linux'      # build scripts' C code is not compared; an empty object stands in when it fails
    cc.write_text('#!/bin/sh\nclang --target=x86_64-unknown-linux-gnu "$@" 2>/dev/null && exit 0\n'
                  'out=\nwhile [ $# -gt 0 ]; do [ "$1" = -o ] && out=$2; shift; done\n'
                  '[ -n "$out" ] && echo | clang --target=x86_64-unknown-linux-gnu -x c -c - -o "$out"\nexit 0\n', encoding="utf-8")
    ar = WORK / 'ar-linux'
    ar.write_text('#!/bin/sh\nfor a in "$@"; do case "$a" in *.a) printf "!<arch>\\n" > "$a"; exit 0;; esac; done\nexit 0\n', encoding="utf-8")
    for p in (cc, ar):
        p.chmod(0o755)
    (WORK / 'libjemalloc.a').write_bytes(b'!<arch>\n')
    return dict(os.environ, CARGO_INCREMENTAL='0', RUSTUP_TOOLCHAIN='1.95.0',
                CC_x86_64_unknown_linux_gnu=str(cc), CXX_x86_64_unknown_linux_gnu=str(cc),
                AR_x86_64_unknown_linux_gnu=str(ar), RANLIB_x86_64_unknown_linux_gnu='true',
                X86_64_UNKNOWN_LINUX_GNU_OPENSSL_LIB_DIR=str(WORK),
                X86_64_UNKNOWN_LINUX_GNU_OPENSSL_INCLUDE_DIR=os.environ.get('OPENSSL_INCLUDE', '/usr/include'),
                JEMALLOC_OVERRIDE=str(WORK / 'libjemalloc.a'))


class Swap:
    """Apply a variant's text edits and lock for the duration of a build, then restore every touched file."""
    def __init__(self, manifest, variant, lock=None):
        edits = dict((variant or {}).get('edits', {}))
        self.edits = {ROOT / path: rows for path, rows in edits.items()}
        self.lock = manifest.with_name('Cargo.lock')
        self.files = {p: None for p in [*self.edits, manifest, self.lock]}
        self.new_lock = lock

    def __enter__(self):
        for path in self.files:
            self.files[path] = path.read_bytes()
        for path, rows in self.edits.items():
            text = path.read_text(encoding="utf-8")
            for old, new in rows:
                if text.count(old) != 1:
                    raise ValueError(f'variant edit not found once in {path}: {old}')
                text = text.replace(old, new)
            path.write_text(text, encoding="utf-8")
        if self.new_lock is not None:
            shutil.copy(self.new_lock, self.lock)
        return self

    def __exit__(self, *exc):
        for path, data in self.files.items():
            path.write_bytes(data)


def manifest_of(tag):
    path = ROOT / VARIANTS[tag]['manifest']
    if not any(path.parent.glob('src/*.rs')) and '[lib]' in path.read_text(encoding="utf-8") and not (path.parent / 'src').exists():
        # vendor census harnesses: an empty library that only names its dependencies
        (path.parent / 'src').mkdir()
        (path.parent / 'src/lib.rs').touch()
    return path


def lock(tag):
    variant, manifest = VARIANTS[tag], manifest_of(tag)
    env = tools()
    out = HERE / 'variants' / tag
    out.mkdir(parents=True, exist_ok=True)
    with Swap(manifest, variant):
        # resolve the edited manifest with the fewest lock changes (no --locked), then pin the releases
        run = subprocess.run([CARGO, 'metadata', '--format-version=1', '--manifest-path', str(manifest)],
                             env=env, capture_output=True, text=True)
        log = ['minimal re-resolution: ' + ('ok' if run.returncode == 0 else 'failed: ' + run.stderr.strip()[-300:])]
        for crate, version in variant.get('precise', {}).items():
            spec = crate if '@' in crate else f'{crate}'
            run = subprocess.run([CARGO, 'update', '--manifest-path', str(manifest), '-p', spec, '--precise', version],
                                 env=env, capture_output=True, text=True)
            log.append(f'{spec} -> {version}: ' + ('ok' if run.returncode == 0 else 'refused: ' + run.stderr.strip().splitlines()[-1]))
        shutil.copy(manifest.with_name('Cargo.lock'), out / 'Cargo.lock')
    (out / 'update.log').write_text('\n'.join(log) + '\n', encoding="utf-8")
    print(tag, *log, sep='\n  ')


def build(tag, variant):
    manifest = manifest_of(tag)
    name = tag + ('+releases' if variant else '')
    if (scan.CACHE / 'compare' / f'{name}.pickle').exists():
        return name, 'cached'
    env = tools()
    env['CARGO_TARGET_DIR'] = str(WORK / name)
    with Swap(manifest, VARIANTS[tag] if variant else None, HERE / 'variants' / tag / 'Cargo.lock' if variant else None):
        base = [CARGO, '--offline', '--locked', '--manifest-path', str(manifest)]
        meta = subprocess.run([CARGO, 'metadata', '--format-version=1', *base[1:], '--filter-platform', TRIPLE],
                              env=env, capture_output=True, text=True)
        if meta.returncode:
            subprocess.run([CARGO, 'fetch', '--locked', '--manifest-path', str(manifest)], env=env, capture_output=True)
            meta = subprocess.run([CARGO, 'metadata', '--format-version=1', *base[1:], '--filter-platform', TRIPLE],
                                  env=env, capture_output=True, text=True)
        if meta.returncode:
            return name, 'metadata: ' + meta.stderr.strip()[-400:]
        names, forks = directories(), (VARIANTS[tag].get('forks', {}) if variant else {})
        remap = []
        for p in json.loads(meta.stdout)['packages']:
            src = Path(p['manifest_path']).parent
            fork = forks.get(f"{p['name']}-{p['version']}")
            if fork:            # the node's forks are recorded relative to the checkout: z_forks/<name>/...
                remap.append(f'--remap-path-prefix={src}=z_forks/{fork}')
                continue
            for d in (f"{p['name']}-{p['version']}", p['name']):
                if d in names:
                    remap.append(f'--remap-path-prefix={src}={HL}z_vendor/{d}')
                    break
        env['CARGO_ENCODED_RUSTFLAGS'] = '\x1f'.join(['-Csave-temps', '-Clinker=true', *remap])
        start = time.time()
        run = subprocess.run([CARGO, 'build', '--release', f'-j{JOBS}', '--target', TRIPLE, *base[1:]],
                             env=env, capture_output=True, text=True)
    if run.returncode:
        shutil.rmtree(WORK / name, ignore_errors=True)
        return name, 'build: ' + run.stderr.strip()[-600:]
    deps = WORK / name / TRIPLE / 'release/deps'
    # DLOC_COMPARE names a drop-in for compare.py (../RE-002-node115-data-object-windows/capture.py keeps bytes too)
    script = os.environ.get('DLOC_COMPARE', str(DOBJ / 'compare.py'))
    out = subprocess.run([sys.executable, script, name, str(deps)], capture_output=True, text=True)
    shutil.rmtree(WORK / name, ignore_errors=True)
    return name, f'{time.time() - start:.0f}s ' + (out.stdout.strip() or out.stderr[-600:])


if __name__ == '__main__':
    args = sys.argv[1:]
    if args and args[0] == '--lock':
        for tag in args[1:]:
            lock(tag)
    else:
        for tag in args:
            for variant in (False, True):
                print(*build(tag, variant), flush=True)
