"""Static-only rebuild of the unregistered risk callback from the RE-007 packet."""
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
PROOF = HERE.parents[1]/'RE-007-node115-part-risk-29-proof'
sys.path.insert(0, str(HERE.parent))
from inventory import own, check, sha
from byte_progress import compare

check(sha((PROOF/'verify.py').read_bytes()) ==
      'bea0daa61a56bc63f3b6b3ac2b3194b91ea51485fc122e837f86797129b3d9f3', 'reference')
proof = runpy.run_path(str(PROOF/'verify.py'))
crate, node = proof['CRATE'], proof['NODE']


def objects(folder):
    # Same package and zero-fuzz patch as RE-007. Compile only.
    dest = folder / crate
    dest.mkdir(parents=True)
    for name in ('Cargo.toml', 'Cargo.lock', 'main.rs'):
        shutil.copyfile(crate/name, dest/name)
    for name in ('vendor', 'tests', '../net-utils', '../node115-consensus',
                 '../node115-risk-spot-hold-reserve'):
        (dest/name).symlink_to((crate/name).resolve(), target_is_directory=True)
    check(sha((dest/'main.rs').read_bytes()) ==
          'cb8d534668452f26fb8906f6345089bba5d9d92af08db378bddcf9fcefab381e', 'base')
    subprocess.run(['patch', '--batch', '--fuzz=0', '-p1', '-i', (crate/'per-user.patch').resolve()],
                   cwd=folder, check=True, stdout=subprocess.PIPE)
    subprocess.run(['cargo', '+1.95.0', 'rustc', '--locked', '--offline', '--release',
                    '-j2', '--manifest-path', crate/'Cargo.toml', '--bin', 'recon', '--',
                    '-Ccodegen-units=4'], check=True, cwd=folder,
                   env=dict(os.environ, CARGO_TARGET_DIR=str(folder), RUSTFLAGS='-C save-temps'))
    return proof['extract'](folder)


def main():
    check(sha(node.read_bytes()) == proof['SHA'] == own.SHA, 'target')
    with tempfile.TemporaryDirectory(dir=Path('work').resolve()) as tmp:
        bodies = objects(Path(tmp))
    rows = []
    print(own.SHA)
    with node.open('rb') as stream:
        elf = proof['ELFFile'](stream)
        for a, body in sorted(bodies.items()):
            target, mask = proof['compare'](elf, a, body)
            fields = [dict(offset=o, type=k, width=4, addend=-4, symbol_contains=s, destination=hex(t))
                      for o, k, s, t in proof['CASES'][a][3]]
            metrics = compare(body, target, fields)
            check(metrics['relocation_qualified'] and len(mask) == metrics['relocation_bytes'], hex(a))
            check(sha(body) in (PROOF/'offline.txt').read_text(), 'previous build')
            rows.append(dict(start=a, end=a+len(body), source_hex=body.hex(), target_hex=target.hex(),
                             relocations=fields, **metrics))
    bad = bytearray(bodies[0x3ddbb40])
    check(bad[0xfe] == 32, 'bucket')
    bad[0xfe] = 24
    check(proof['differences'](bad, target)-mask == {0xfe} and rows[-1]['start'] == 0x3ddbb40, 'mutation')
    result = json.dumps(dict(sha256=own.SHA, records=rows), indent=2, sort_keys=True)+'\n'
    out = HERE/'risk.json'
    if '--write' in sys.argv:
        out.write_text(result)
    check(out.read_text() == result, 'snapshot')
    print(sha(result.encode()), 'bucket mutation rejected')


if __name__ == '__main__':
    main()
