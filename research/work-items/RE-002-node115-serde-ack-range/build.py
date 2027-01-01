"""Compile typed visitors against the locked Wave 3 libraries without linking a binary."""
import argparse
import json
import os
from pathlib import Path
import subprocess

from rebuild import HERE, WAVE, TRACKERS, digest, pinned, require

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
                  for f in sorted(directory.glob(alias + '-*/lib-*'))
                  if not f.name.endswith('.json') and f.read_text() == expected]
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
    # Keep the SzPriv and PxPriv codecs from the independent typed reader.
    records = pinned(base / TRACKERS,
                     '00aa602b17da5809c93dc3750adf285722da8001ca7cc5cf17fefe51cb136b35').splitlines(True)
    macros = out / 'qty.rs'
    macros.write_bytes(b''.join(records[163:192] + [records[193]] + records[419:451]))
    pinned(macros, 'f81a9a734ccdda47db22eecf872484e6937e71e4bc0935c4e6cefaeb426efd82')
    for name in ('typed.rs', 'main.rs', 'capture.py'):
        (out / name).write_bytes((HERE / name).read_bytes())
    capture = out / 'capture.py'
    capture.chmod(0o755)
    env = dict(os.environ, CAPTURE_OBJECTS=str(out / 'objects'))
    directory = release / '.fingerprint'
    path, = sorted(directory.glob(MATRIX + '-*/bin-' + MATRIX + '.json'))
    links = resolve(release, json.loads(path.read_bytes()))
    probe = {k: lib for k, lib in links.items() if k in ('chrono', 'serde', 'serde_json')}
    options = ['--crate-type=rlib', '-Clinker-plugin-lto', '-Cembed-bitcode=no',
               '-Csymbol-mangling-version=v0']
    compile_one(release, 'typed', out / 'typed.rs', probe, options, out, env)
    binary = {'typed': out / 'libtyped.rlib', 'tikv_jemallocator': links['tikv_jemallocator']}
    options = ['-Clto=thin', '-Csymbol-mangling-version=v0', '-Clinker=' + str(capture)]
    compile_one(release, 'read_acks', out / 'main.rs', binary, options, out, env)


if __name__ == '__main__':
    main()

