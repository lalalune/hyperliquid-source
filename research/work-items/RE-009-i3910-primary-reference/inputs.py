"""From a checkout root, fingerprint the original build, reference and path dependencies."""
from hashlib import sha256
from pathlib import Path
import os
import tomllib

WI = Path('research/work-items')
A = WI / 'RE-009-i3910-archive-private-placement'
E = WI / 'RE-009-i3910-entry8'
P = WI / 'RE-009-i3910-archive-decoders'
F = WI / 'RE-009-i3910-storage-reference-check'
H = WI / 'RE-008-alt-state-type-decoders/harness/misc'
D = WI / 'RE-009-node115-db-table-delete'
T = WI / 'RE-006-node115-transport-4of4-dec24-raw-equal-wave1'


def inputs():
    paths = [base / 'build.sh' for base in (A, E, P)]
    paths += [A / 'table.rs', A / 'archive.rs', E / 'table.rs', E / 'entry.rs']
    paths += [base / name for base in (A, D) for name in ('Cargo.toml', 'Cargo.lock')]
    paths += [H, D / 'rocks-sys', Path('src/node115-base/src/build_mode.rs'),
              Path('src/node115-db/vendor/librocksdb-sys-0.11.0+8.1.1/rocksdb/include/rocksdb/c.h')]
    paths += [F / 'refs.py', F / 'verify.py', T / 'placer.py', T / 'raw_equal.py',
              WI / 'RE-006-node115-transport-unwind-closure-dec24/closure.py',
              WI / 'RE-009-node115-storage-4of4-dec24-raw-equal-wave2/rules.py',
              WI / 'RE-009-node115-storage-4of4-dec24-raw-equal-wave3/deep.py']
    paths += [Path('tools') / name for name in ('elf_index.py', 'fde_extents.py',
                                                'unwind_compare_115.py', 'reproduce.py')]
    paths += sorted(Path('research/byte-windows').glob('*native-librar*.json'))
    cross = WI / 'RE-009-i3910-archive-cross'
    evm = WI / 'RE-011-node115-evm-block-writers/harness'
    paths += [cross / 'link.sh', *sorted(cross.glob('*.rs')), evm,
              WI / 'RE-011-evm-archive-rmp-5af60d0/evm.patch',
              WI / 'RE-012-node115-tuple-line-writers/probe/base',
              WI / 'RE-009-i3910-storage-dec24-block-write/harness/row/src/put.rs']
    for base in A, H, evm:
        manifest = tomllib.loads((base / 'Cargo.toml').read_text())
        for deps in manifest.get('dependencies', {}), manifest['patch']['crates-io']:
            for dep in deps.values():
                if isinstance(dep, dict) and 'path' in dep:
                    paths.append(Path(os.path.normpath(base / dep['path'])))
    return sorted(set(paths))


def main():
    print('input\tfiles\tsha256')
    for path in inputs():
        if path.is_file():
            print(f'{path}\t1\t{sha256(path.read_bytes()).hexdigest()}')
        else:
            files = sorted(f for f in sorted(path.rglob('*')) if f.is_file())
            if not files:
                raise ValueError(path)
            tree = ''.join(f'{sha256(f.read_bytes()).hexdigest()}  {f.relative_to(path)}\n' for f in files)
            print(f'{path}/\t{len(files)}\t{sha256(tree.encode()).hexdigest()}')


if __name__ == '__main__':
    main()
