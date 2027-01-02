#!/usr/bin/env python3
"""Static #115 extent comparison and offline Rust replay; no captured execution."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from fde_extents import fde_extents
from elf_index import sections


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


V = load('rmp', HERE.parent / 'RE-001-i3925-vaults-vault-rmp-serialize/verify.py')
sha = lambda b: hashlib.sha256(b).hexdigest()


def run(args, cwd=ROOT, env=None, success=True):
    result = subprocess.run(args, cwd=cwd, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    print('$', ' '.join(map(str, args)), flush=True)
    print(result.stdout, end='', flush=True)
    if not ((result.returncode == 0) == success):
        raise AssertionError(result.returncode)
    return result.stdout


def main():
    data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    if not (sha(data) == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'):
        raise AssertionError()
    extents = {r['start']: r['end'] for r in fde_extents(data)[1]}
    if not (extents[0x3694920] == 0x3694ba9):
        raise AssertionError()
    if not (extents[0x4556410] == 0x4556544):
        raise AssertionError()
    if not (extents[0x455b7b0] == 0x455b8cc):
        raise AssertionError()
    if not (extents[0x63efec0] == 0x63eff7e):
        raise AssertionError()
    def read(va, size):
        matches = [s for s in sections(data) if s['type'] != 8 and s['address'] <= va and va + size <= s['address'] + s['size']]
        if not (len(matches) == 1):
            raise AssertionError()
        at = matches[0]['offset'] + va - matches[0]['address']
        return data[at:at+size]
    witnesses = {0x36949d9: 'e8321aec00', 0x3694acb: 'e8e06cec00', 0x3694b3d: 'ff15b5afe402', 0x44a9687: 'e894b21eff', 0x3694b87: 'c6430102'}
    for va, expected in witnesses.items():
        if not (read(va, len(expected)//2).hex() == expected):
            raise AssertionError()
    print('Target digest, four FDE extents and five pinned call/branch witnesses PASS')
    target = read(0x3694920, 649)
    fixture = ROOT / 'src/node115-vault-weight-update/tests/extra_term_vectors.tsv'
    if not (sha(fixture.read_bytes()) == '08017a5c520c12078c9b6bb051872fdaf30f2f1958f3d4211e8524a55c962d8b'):
        raise AssertionError()
    manifest = HERE / 'Cargo.toml'
    work = ROOT / 'work/vaults-conversion'
    work.mkdir(parents=True, exist_ok=True)
    results = []
    with tempfile.TemporaryDirectory(dir=work) as temporary:
        temp = Path(temporary)
        for i in range(2):
            env = dict(os.environ, CARGO_TARGET_DIR=str(temp / str(i)))
            run(['cargo', '+1.95.0', 'rustc', '--offline', '--locked', '--release', '--manifest-path', str(manifest), '--', '--emit=obj', '-C', 'codegen-units=1'], env=env)
            objs = list((temp/str(i)/'release/deps').glob('vault_extra_conversion-*.o'))
            if not (len(objs) == 1):
                raise AssertionError()
            functions = list(V.object_relocated_functions(objs[0].read_bytes()))
            fn = [f for f in functions if '7convert' in f[0]]
            if not (len(fn) == 1):
                raise AssertionError()
            _, body, relocs = fn[0]
            results.append((body, relocs))
            run(['cargo', '+1.95.0', 'test', '--offline', '--locked', '--release', '--manifest-path', str(manifest)], env=env)
        if not (results[0] == results[1]):
            raise AssertionError()
        body, relocs = results[0]
        if not (len(body) == 617 and len(target) == 649):
            raise AssertionError()
        record = {'target_sha256': sha(data), 'target_start': '0x3694920', 'target_length': len(target), 'source_length': len(body), 'source_sha256': sha(body), 'target_body_sha256': sha(target), 'relocations_unqualified': relocs, 'comparison': 'extent-mismatch; no masks, no placement, no identity credit', 'fixture_rows': 761, 'layout_pairs': 9, 'comparisons_per_build': 6849}
        encoded = json.dumps(record, indent=2) + '\n'
        if '--write' in sys.argv:
            (HERE/'records.json').write_text(encoded)
            (HERE/'candidate.bin').write_bytes(body)
        else:
            if not ((HERE/'records.json').read_text() == encoded):
                raise AssertionError()
            if not ((HERE/'candidate.bin').read_bytes() == body):
                raise AssertionError()
        # Copy to an isolated crate, with explicit fixture and dependency paths.
        copy = temp / 'control'
        shutil.copytree(HERE, copy, ignore=shutil.ignore_patterns('target', '__pycache__'))
        (copy/'Cargo.toml').write_text(manifest.read_text().replace('../../../src/node115-vault-weight-update', str(ROOT/'src/node115-vault-weight-update')))
        test = copy/'tests/vectors.rs'
        test.write_text(test.read_text().replace('../../../../src/node115-vault-weight-update/tests/extra_term_vectors.tsv', str(fixture)))
        source = (HERE/'amount.rs').read_text()
        for label, old, new in [('scale', '100_000_000_000_000', '10_000_000_000_000'), ('rounding', 'product.div_ceil(SCALE)', 'product / SCALE'), ('lane', 'usize::from(!borrow)', 'usize::from(borrow)')]:
            if not (old in source):
                raise AssertionError()
            (copy/'amount.rs').write_text(source.replace(old, new))
            env = dict(os.environ, CARGO_TARGET_DIR=str(temp/'mutants'/label))
            run(['cargo', '+1.95.0', 'test', '--offline', '--locked', '--manifest-path', str(copy/'Cargo.toml'), '--no-run'], env=env)
            run(['cargo', '+1.95.0', 'test', '--offline', '--locked', '--manifest-path', str(copy/'Cargo.toml'), '--test', 'vectors'], env=env, success=False)
            print('Negative control rejected:', label)
    print('PASS: two clean deterministic builds; 6849 cases each; 3 compiled negative controls rejected; 617/649 extent mismatch preserved; no registered window')


if __name__ == '__main__':
    main()
