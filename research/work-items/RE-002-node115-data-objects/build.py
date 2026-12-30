#!/usr/bin/env python3
"""Rebuild a committed harness for x86_64-unknown-linux-gnu and compare its data objects.

No harness source is changed. Cargo runs locked and offline (locked crates.io
packages missing from the local cache are fetched first), with at most three jobs. The only additions are -C save-temps (keeps the ThinLTO objects), a no-op
linker, and --remap-path-prefix for vendored crates, whose source directory in
node #115 is /home/ubuntu/hl/code_Mainnet/z_vendor/<crate>[-<version>]. The
paths come from the node's own list of crate directories; line and column
numbers are the compiler's.
"""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time

import scan

TRIPLE = 'x86_64-unknown-linux-gnu'
CARGO = os.environ.get('CARGO_BIN', '/opt/homebrew/opt/rustup/bin/cargo')
WORK = scan.ROOT / 'work/dobj'
VENDOR = '/home/ubuntu/hl/code_Mainnet/z_vendor/'


def crate_directories():
    data = scan.NODE.read_bytes()
    return {m.decode() for m in re.findall(re.escape(VENDOR).encode() + rb'([\w.+-]+)/', data)}


def wrapper():
    """C compiler for build scripts: clang for the target, or an empty object."""
    path = WORK / 'cc-linux'
    path.write_text('#!/bin/sh\n/usr/bin/clang --target=x86_64-unknown-linux-gnu "$@" 2>/dev/null && exit 0\n'
                    'out=\nwhile [ $# -gt 0 ]; do [ "$1" = -o ] && out=$2; shift; done\n'
                    '[ -n "$out" ] && echo | /usr/bin/clang --target=x86_64-unknown-linux-gnu -x c -c - -o "$out"\nexit 0\n', encoding="utf-8")
    path.chmod(0o755)
    ar = WORK / 'ar-linux'      # the archives are never read, only the Rust objects are
    ar.write_text('#!/bin/sh\nfor a in "$@"; do case "$a" in *.a) printf "!<arch>\\n" > "$a"; exit 0;; esac; done\nexit 0\n', encoding="utf-8")
    ar.chmod(0o755)
    return path


def build(manifest, tag, keep=False):
    manifest = (scan.ROOT / manifest).resolve()
    if not any(manifest.parent.glob('src/*.rs')) and '[lib]' in manifest.read_text(encoding="utf-8"):
        # vendor census harnesses: an empty library that only names its dependencies
        copy = WORK / f'{tag}-src'
        shutil.copytree(manifest.parent, copy, dirs_exist_ok=True)
        (copy / 'src').mkdir(exist_ok=True)
        (copy / 'src/lib.rs').touch()
        manifest = copy / 'Cargo.toml'
    names = crate_directories()
    env = dict(os.environ, CARGO_TARGET_DIR=str(WORK / tag), CARGO_INCREMENTAL='0', RUSTUP_TOOLCHAIN='1.95.0',
               CC_x86_64_unknown_linux_gnu=str(wrapper()), CXX_x86_64_unknown_linux_gnu=str(wrapper()),
               AR_x86_64_unknown_linux_gnu=str(WORK / 'ar-linux'), RANLIB_x86_64_unknown_linux_gnu='/usr/bin/true',
               # openssl-sys only reads the version from the headers; libssl is not linked
               X86_64_UNKNOWN_LINUX_GNU_OPENSSL_LIB_DIR=str(WORK),
               X86_64_UNKNOWN_LINUX_GNU_OPENSSL_INCLUDE_DIR='/opt/homebrew/opt/openssl@3/include',
               JEMALLOC_OVERRIDE=str(WORK / 'libjemalloc.a'))
    env['PATH'] = f"{Path(CARGO).parent}:{env['PATH']}"
    (WORK / 'libjemalloc.a').write_bytes(b'!<arch>\n')
    base = [CARGO, '--offline', '--locked', '--manifest-path', str(manifest)]
    meta = subprocess.run([base[0], 'metadata', '--format-version=1', *base[1:], '--filter-platform', TRIPLE],
                          env=env, capture_output=True, text=True)
    if meta.returncode:    # locked crates.io packages not in the local cache yet
        subprocess.run([CARGO, 'fetch', '--locked', '--manifest-path', str(manifest)],
                       env=env, capture_output=True)
        meta = subprocess.run([base[0], 'metadata', '--format-version=1', *base[1:], '--filter-platform', TRIPLE],
                              env=env, capture_output=True, text=True)
    if meta.returncode:
        return f'metadata: {meta.stderr.strip()[-300:]}'
    remap = []
    for p in json.loads(meta.stdout)['packages']:
        for name in (f"{p['name']}-{p['version']}", p['name']):
            if name in names:
                remap.append(f"--remap-path-prefix={Path(p['manifest_path']).parent}={VENDOR}{name}")
                break
    env['CARGO_ENCODED_RUSTFLAGS'] = '\x1f'.join(['-Csave-temps', '-Clinker=/usr/bin/true', *remap])
    start = time.time()
    run = subprocess.run([base[0], 'build', '--release', '-j3', '--target', TRIPLE, *base[1:]],
                         env=env, capture_output=True, text=True)
    if run.returncode:
        shutil.rmtree(WORK / tag, ignore_errors=True)
        return f'build: {run.stderr.strip()[-600:]}'
    deps = WORK / tag / TRIPLE / 'release/deps'
    out = subprocess.run([sys.executable, str(Path(__file__).with_name('compare.py')), tag, str(deps)],
                         capture_output=True, text=True)
    if not keep:
        shutil.rmtree(WORK / tag)
    return f'{time.time() - start:.0f}s {out.stdout.strip() or out.stderr[-600:]}'


if __name__ == '__main__':
    for item in sys.argv[1:]:
        tag = re.sub(r'^RE-\d+-', '', '-'.join(Path(item).parts[2:-1])) if item.startswith('research') else Path(item).parent.name
        if (scan.CACHE / 'compare' / f'{tag}.pickle').exists():
            continue
        print(tag, build(item, tag), flush=True)
