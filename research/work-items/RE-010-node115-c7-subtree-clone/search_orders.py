#!/usr/bin/env python3
"""Search the declaration order of C7 against 0x51f9480 (static: the probe is compiled, never run).

Builds one crate with every order of the fields n, o, r, m, a, x, b that keeps n, o, m in sequence (840 structs),
each used through BTreeMap<[u64; 4], _>::clone like the node, and prints which out-of-line derived clones equal
the node 115 body outside their relocation fields.   search_orders.py BUILD_DIR
"""
import importlib.util
import itertools
import os
from pathlib import Path
import re
import subprocess
import sys

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('c7_rebuild', HERE/'rebuild.py')
rb = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rb)
START, LENGTH = 0x51F9480, 499
FIELDS = dict(n='String', o='String', r='[u32; 3]', m='L1Map<A, (u64, Option<bool>)>', a='A', x='u64', b='bool')
DERIVE = chr(35)+'[derive(Clone)]'


def orders():
    for p in itertools.permutations('noramxb'):
        if [c for c in p if c in 'nom'] == ['n', 'o', 'm']:
            yield ''.join(p)


def write(folder):
    lib = (HERE/'crates/cs/src/lib.rs').read_text()
    head = lib[:lib.index(DERIVE+'\npub struct C7')]
    body, calls = [], []
    for k in orders():
        fields = ', '.join(f'{c}: {FIELDS[c]}' for c in k)
        body.append(DERIVE+f'\npub struct P{k} {{ {fields} }}\n')
        calls.append(f'    black_box(<BTreeMap<[u64; 4], P{k}> as Clone>::clone as fn(&BTreeMap<[u64; 4], P{k}>) -> BTreeMap<[u64; 4], P{k}>);')
    crate = folder/'crates/cs'
    (crate/'src').mkdir(parents=True, exist_ok=True)
    (crate/'Cargo.toml').write_text((HERE/'crates/cs/Cargo.toml').read_text())
    run = chr(35)+'[inline(never)]\npub fn run() {\n'+'\n'.join(calls)+'\n}\n'
    (crate/'src/lib.rs').write_text(head+''.join(body)+run)
    (folder/'src').mkdir(exist_ok=True)
    (folder/'src/main.rs').write_text((HERE/'src/main.rs').read_text())
    root = HERE.parents[2]
    toml = (HERE/'Cargo.toml').read_text().replace('"../../../', '"'+str(root)+'/')
    (folder/'Cargo.toml').write_text(toml)
    (folder/'Cargo.lock').write_text((HERE/'Cargo.lock').read_text())


def main():
    out = Path(sys.argv[1]).resolve()
    src = out/'probe'
    write(src)
    env = {**os.environ, 'CARGO_TARGET_DIR': str(out/'target'), 'RUSTFLAGS': '-Csymbol-mangling-version=v0'}
    subprocess.run(['cargo', '+1.95.0', 'rustc', '--release', '--locked', '--offline', '--', '-Csave-temps'],
                   cwd=src, env=env, check=True, capture_output=True)
    built = rb.functions(out/'target')
    target = rb.insert.Target().body(START)
    sizes, equal = {}, []
    for name, entry in sorted(built.items()):
        m = re.search(r'8P([a-z]{7})NtNtCs\w+_4core5clone5Clone5clone\Z', name)
        if not m:
            continue
        code, rows = entry[0], entry[1]
        sizes[m[1]] = len(code)
        masked = {i for r in rows for i in range(r[0], r[0]+4)}
        if len(code) == LENGTH and all(a == b for i, (a, b) in enumerate(zip(code, target)) if i not in masked):
            equal.append(m[1])
    print('orders', len(list(orders())), 'clones found', len(sizes))
    print('orders whose clone is', LENGTH, 'bytes:', sum(1 for v in sizes.values() if v == LENGTH))
    print('equal outside relocations:', equal)


if __name__ == '__main__':
    main()
