"""Compiler probe for the core L1 open packet (no captured binary is read or run).

Builds model/async_probe.rs against rust-rocksdb 0.21.0 with rustc +1.95.0 twice, with and
without --cfg noasync, and prints which DB::open / open_cf instances become mono items.
Needs the rocksdb 0.21.0 crate in the local cargo registry (--offline) and RUSTC_BOOTSTRAP
for -Zprint-mono-items. librocksdb is not built or linked (an empty librocksdb.a stands in; lib only).
"""
from __future__ import annotations

import os, re, subprocess, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
WORK = REPO / 'work/RE-009-node115-core-l1-async-probe'
TOML = """[package]
name = "probe"
version = "0.1.0"
edition = "2021"

[lib]
path = "%s"

[dependencies]
rocksdb = { version = "=0.21.0", default-features = false }

[profile.release]
opt-level = 3
lto = "thin"
overflow-checks = true
codegen-units = 256
"""
WANT = re.compile(r'DBWithThreadModeInner>::(open|open_cf)::<|^MONO_ITEM fn (open_sync|drive|open_async)')


def run(variant, extra):
    (WORK / 'emptylib').mkdir(parents=True, exist_ok=True)
    if not (WORK / 'emptylib/librocksdb.a').exists():
        subprocess.run(['ar', 'rcs', str(WORK / 'emptylib/librocksdb.a')], check=True)
    (WORK / 'Cargo.toml').write_text(TOML % (HERE / 'model/async_probe.rs').as_posix())
    env = dict(os.environ, RUSTC_BOOTSTRAP='1', ROCKSDB_LIB_DIR=str(WORK / 'emptylib'), ROCKSDB_STATIC='1',
               CARGO_TARGET_DIR=str(WORK / ('target-' + variant)))
    subprocess.run(['cargo', '+1.95.0', 'clean', '--offline', '--release', '-p', 'probe', '--manifest-path', str(WORK / 'Cargo.toml')],
                   env=env, capture_output=True)
    cmd = ['cargo', '+1.95.0', 'rustc', '--offline', '--release', '--lib', '--manifest-path', str(WORK / 'Cargo.toml'),
           '--', '-Zprint-mono-items=yes'] + extra
    r = subprocess.run(cmd, env=env, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr[-2000:]
    rows = []
    for ln in r.stdout.splitlines():
        if not ln.startswith('MONO_ITEM fn ') or 'closure' in ln or 'Map<' in ln or 'Chain<' in ln:
            continue
        ln = ln.replace('rocksdb::DBCommon::<rocksdb::SingleThreaded, rocksdb::db::DBWithThreadModeInner>', 'DBCommon<..DBWithThreadModeInner>')
        if WANT.search(ln):
            name, _, where = ln[len('MONO_ITEM fn '):].partition(' @@ ')
            rows.append((name, re.sub(r'probe\.[0-9a-f]+-', '', where)))
    print('== variant %s: %s' % (variant, ' '.join(extra) or '(async caller present)'))
    for name, where in sorted(rows):
        print('MONO', name, '@@', where)
    return {n for n, _w in rows}


def main():
    print(subprocess.run(['rustc', '+1.95.0', '-V'], capture_output=True, text=True).stdout.strip())
    a = run('async', [])
    b = run('noasync', ['--cfg', 'noasync'])
    inst = 'DBCommon<..DBWithThreadModeInner>::open::<&std::path::PathBuf>'
    assert inst in a, 'async variant lacks a DB::open instance'
    assert inst not in b, 'sync-only variant has a DB::open instance'
    print('PROBE PASS: DB::open::<&PathBuf> is its own mono item only when an async fn body calls it; '
          'with only the sync caller no DB::open instance is emitted and open_cf is the outermost rocksdb instance')


if __name__ == '__main__':
    sys.exit(main())
