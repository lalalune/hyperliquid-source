#!/usr/bin/env python3
"""Controls: the probe with its newtypes removed, compared with node 115's clone at 0x5208e20.

  python3 -B controls.py DIR   copy the probe into DIR, build three variants and the packet's own, and report

For each variant it prints the length of Value48::clone and, when the length is the node's, the number of bytes
outside relocation fields that differ. Static only: nothing is run.
"""
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path


def _rmtree_strict(path):
    """rmtree that tolerates a missing path but surfaces real deletion errors."""
    try:
        shutil.rmtree(path)
    except FileNotFoundError:
        pass


HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import rebuild  # noqa: E402

START, END = 0x5208e20, 0x5208f6c
PROBE = 'l1map_copies_wrapped_maps.rs'
VARIANTS = {
    'packet': [],
    'plain_map': [('pub WrappedMap, pub WrappedTree', 'pub layouts::L1Map<u64, u64>, pub WrappedTree')],
    'plain_tree': [('pub WrappedMap, pub WrappedTree', 'pub WrappedMap, pub layouts::BTreeMap<u64, layouts::Bytes<12>>')],
    'plain_both': [('pub WrappedMap, pub WrappedTree',
                    'pub layouts::L1Map<u64, u64>, pub layouts::BTreeMap<u64, layouts::Bytes<12>>')],
}


def main():
    base = Path(sys.argv[1]).resolve()
    node = rebuild.ops.rows.insert.Target().body(START)
    source = (HERE/'src/bin'/PROBE).read_text().replace('"../../../', '"%s/' % HERE.parent)
    work = base/'probe'
    _rmtree_strict(work)
    (work/'src/bin').mkdir(parents=True)
    for name in ('Cargo.toml', 'Cargo.lock', 'rust-toolchain.toml'):
        shutil.copy(HERE/name, work/name)
    for variant, edits in VARIANTS.items():
        text = source
        for old, new in edits:
            assert old in text
            text = text.replace(old, new)
        (work/'src/bin'/('l1map_copies_v_%s.rs' % variant)).write_text(text)
    env = {**os.environ, 'CARGO_TARGET_DIR': str(base/'target'), 'CARGO_INCREMENTAL': '0',
           'RUSTFLAGS': '-Csymbol-mangling-version=v0 -Csave-temps'}
    subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--locked', '--bins'], cwd=work, env=env, check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for variant in VARIANTS:
        objects = sorted((base/'target/release/deps').glob('l1map_copies_v_%s-*.o' % variant))
        found = None
        for path in objects:
            if path.read_bytes()[:4] != b'\x7fELF':
                continue
            obj = rebuild.ops.rows.insert.Object(path)
            for name, kind, section, value, size in obj.symbols:
                if kind == 2 and section and '7Value48NtNtCsgEmfK2I1SDS_4core5clone5Clone5clone' in name:
                    code = obj.content(section)[value:value+size]
                    links = [a-value for a, k, x, n in obj.relocations(section) if value <= a < value+size]
                    found = (code, links)
        if found is None:
            print(json.dumps(dict(variant=variant, clone='inlined (no out-of-line Value48::clone)')))
            continue
        code, links = found
        masked = {i for a in links for i in range(a, a+4)}
        differ = sum(1 for i, (a, b) in enumerate(zip(code, node)) if i not in masked and a != b)
        print(json.dumps(dict(variant=variant, length=len(code), node_length=len(node),
                              differing_bytes_outside_relocations=differ if len(code) == len(node) else None)))


if __name__ == '__main__':
    main()
