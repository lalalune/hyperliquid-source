"""Compile one extra U64 instantiation in the locked Wave-3 matrix. No binary is linked or run."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess

from rebuild import HERE, WAVE, digest, pinned, require

MATRIX = 'thinlto_w3_matrix'
RUSTC = ['rustc', '+1.95.0']
TARGET = 'x86_64-unknown-linux-gnu'


def resolve(release, metadata):
    links = {}
    for _, name, _, fingerprint in metadata['deps']:
        if name == 'build_script_build':
            continue
        expected = fingerprint.to_bytes(8, 'little').hex()
        crate = name.removesuffix('_16')
        directory = release / '.fingerprint'
        match, = [f for alias in {crate, crate.replace('_', '-')}
                  for f in directory.glob(alias + '-*/lib-*')
                  if not f.name.endswith('.json') and f.read_text(encoding="utf-8") == expected]
        stem = 'lib' + crate + '-' + match.parent.name.split('-')[-1] + '.rlib'
        links[name] = release / 'deps' / stem
    return links


def compile_one(release, name, source, links, options, output, env):
    cmd = [*RUSTC, '--edition=2021', '--crate-name', name, '-Copt-level=3',
           '-Coverflow-checks=yes', '-Ccodegen-units=16', '--target', TARGET,
           '--out-dir', str(output), *options]
    for directory in (release, release.parents[1] / 'release'):
        cmd.extend(['-L', 'dependency=' + str(directory / 'deps')])
    for alias, path in links.items():
        print(alias, path.name, digest(path.read_bytes()), flush=True)
        cmd.extend(['--extern', f'{alias}={path}'])
    cmd.append(str(source))
    print(' '.join(cmd), flush=True)
    subprocess.run(cmd, check=True, env=env)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--wave-release', required=True, type=Path)
    cli.add_argument('--evidence-root', type=Path, default=HERE.parent)
    cli.add_argument('--out', required=True, type=Path)
    cli.add_argument('--alternate', action='store_true')
    args = cli.parse_args()
    release = args.wave_release.resolve()
    base = args.evidence_root.resolve()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    version = subprocess.check_output([*RUSTC, '-vV']).decode()
    print(version, flush=True)
    require('59807616e1fa2540724bfbac14d7976d7e4a3860' in version, 'rustc')
    directory = base / WAVE / 'w3_matrix'
    pinned(directory/'Cargo.toml', 'f429c8700bc159827b526caec1e2961e8b7c0230d51211ef5abaeb11cfabfe10')
    pinned(directory/'Cargo.lock', '898d3b0c71e4b2cbcb06622139537647d36530a01bcbd0fb474a2e10db714a59')
    original = pinned(directory/'src/main.rs',
                      '5d12c7adef93db9aa382d28236dda8b0390c67c478a7275cd7889b9e47e3a0ee')
    after = b'    ex_vec_serde(u1, u2);\n'
    extra = b'    ex_vec_serde(ruint::aliases::U64::from(1u64), ruint::aliases::U64::from(2u64));\n'
    source = out / 'f.rs'
    source.write_bytes(original.replace(after, after + extra))
    pinned(source, 'c8f856c7d34c2660c6228739cc7b34fdf400527ce7d738fbba08700dc8bd5e66')
    capture = out / 'capture.py'
    capture.write_bytes((HERE / 'capture.py').read_bytes())
    capture.chmod(0o755)
    env = dict(os.environ, CAPTURE_OBJECTS=str(out / 'objects'))
    directory = release / '.fingerprint'
    path, = directory.glob(MATRIX + '-*/bin-' + MATRIX + '.json')
    links = resolve(release, json.loads(path.read_bytes()))
    if args.alternate:
        # Replace just the matrix's direct serde_json dependency, with the same features.
        path = directory / links['serde_json'].stem[3:] / 'lib-serde_json.json'
        metadata = json.loads(path.read_bytes())
        options = ['--crate-type=rlib', '-Clinker-plugin-lto', '-Cembed-bitcode=no',
                   '--cfg', 'fast_arithmetic="64"']
        features = json.loads(metadata['features'])
        require(features == ['default', 'raw_value', 'std', 'unbounded_depth'], 'JSON features')
        for feature in features:
            options.extend(['--cfg', f'feature="{feature}"'])
        src = base.parents[1] / 'src/global-constants/vendor/serde_json-1.0.152'
        data = b''.join(str(p.relative_to(src)).encode() + b'\0' + sha256(p.read_bytes()).digest()
                        for p in sorted(src.glob('src/**/*.rs')))
        require(digest(data) == '1d35b67835a96f430eeddeef486d64672b810a71fc703ce857005ea29d908fda',
                'serde_json 1.0.152 source')
        compile_one(release, 'serde_json', src / 'src/lib.rs', resolve(release, metadata),
                    options, out, env)
        links['serde_json'] = out / 'libserde_json.rlib'
    options = ['-Clto=thin', '-Csymbol-mangling-version=v0', '-Clinker=' + str(capture)]
    compile_one(release, MATRIX, source, links, options, out, env)


if __name__ == '__main__':
    main()

