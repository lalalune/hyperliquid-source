"""Compile typed writers against the locked Wave 13 libraries without linking a binary."""
import argparse
import json
import os
from pathlib import Path
import subprocess

from rebuild import HERE, WAVE, digest, pinned, require

MATRIX = 'hl_node115_rmp_json_'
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
    cli.add_argument('--set-release', required=True, type=Path)
    cli.add_argument('--set15-release', required=True, type=Path)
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
    harness = base / WAVE / 'harness'
    pinned(harness/'Cargo.toml', '70652a48f826746b832ae87995169be5658a087bd8ee8f842f82c9398fd42582')
    pinned(harness/'Cargo.lock', '33242a1efdbc5f1aeb6031f04ef29de7d65bde3d3a08d8165f99703d75639811')
    pinned(harness/'lib_rj/Cargo.toml', '7ae6948832ddb0e02d0bcf2ee35b97fe09da2d33bc4aeac60f0a0b501887377c')
    pinned(harness/'bin_rj/Cargo.toml', '90c38de20b7911266359049fa4e87277cdffb61edf7ebbf1547901d9729e9425')
    directory = release / '.fingerprint'
    links = {}
    for kind in ('lib', 'bin'):
        path, = directory.glob(MATRIX + kind + '-*/' + kind + '-' + MATRIX + kind + '.json')
        links.update(resolve(release, json.loads(path.read_bytes())))
    matrix = base/'RE-005-node115-wave20-rmp-serde-a-census/harness/bin_vec/src'
    unknown = pinned(matrix/'unk.rs','ce36baf51b4858c3ed03eb418a0f9f20f213cd29426bcfc71fd10cdc8c03cfda')
    repository = base/'RE-001-i3925-vaults-btreeset-collect-seq/harness'
    pinned(repository/'Cargo.lock','b67916702fc022323f6291fdea2b1e79e48d9ad1b913f982ac9c530b4e9854a1')
    pinned(repository/'Cargo.toml','9a7b1dc088979f357d3ea10c6ec002de6dea39eba485ede47983ee66bddb77fb')
    pinned(repository/'sets/Cargo.toml','e0b2d9184820b10015d7e5b871c8770e5c8b4cc507d04ad3a04fbb43c124fa65')
    pinned(repository/'sets/src/lib.rs','074b8c279615eb265356c9e4e0b7b8f3b372e569a8b6b6d3c6bb3f5af7e8e3f7')
    pinned(HERE/'rmp14.lock','8c5d4ec01bf287028f8ebe6e6868552379d6cd6ca44f4b5596f58bd76e8b90f2')
    for variant in ('actual', 'control', 'rmp15'):
        dep = (args.set15_release if variant=='rmp15' else args.set_release).resolve()
        path, = (dep / '.fingerprint').glob('sets-*/lib-sets.json')
        deps = resolve(dep, json.loads(path.read_bytes()))
        require(set(deps)=={'serde','rmp_serde','primitive_types'}, 'set bindings')
        rmp = dep/'.fingerprint'/deps['rmp_serde'].stem[3:].replace('rmp_serde','rmp-serde')/'lib-rmp_serde.json'
        binding = resolve(dep, json.loads(rmp.read_bytes()))['rmp']
        lock = '0.8.15' if variant=='rmp15' else '0.8.14'
        require('/rmp-'+lock+'/' in binding.with_suffix('.d').with_name(binding.stem[3:]+'.d').read_text(encoding="utf-8"),
                'RMP depfile')
        print('rmp',lock,digest(binding.read_bytes()),flush=True)
        work = out / variant
        work.mkdir()
        (work/'unk.rs').write_bytes(unknown)
        for name in ('typed.rs', 'main.rs', 'capture.py'):
            (work / name).write_bytes((HERE / name).read_bytes())
        capture = work / 'capture.py'
        capture.chmod(0o755)
        env = dict(os.environ, CAPTURE_OBJECTS=str(work / 'objects'))
        options = ['--crate-type=rlib', '-Clinker-plugin-lto', '-Cembed-bitcode=no',
                   '-Csymbol-mangling-version=v0', '--remap-path-prefix=' + str(work) + '=/probe']
        probe = deps
        compile_one(dep, 'typed', work/'typed.rs', probe,
                    [*options, '--cfg', 'control' if variant=='control' else 'actual'], work, env)
        binary = {'typed': work/'libtyped.rlib', 'tikv_jemallocator': links['tikv_jemallocator']}
        opts = ['-L', 'dependency=' + str(work), '-Clto=thin', '-Csymbol-mangling-version=v0',
                '-L', 'dependency=' + str(dep / 'deps'), '-L', 'dependency=' + str(dep.parents[1] / 'release/deps'),
                '-Clinker=' + str(capture)]
        compile_one(release, 'field', work / 'main.rs', binary, opts, work, env)


if __name__ == '__main__':
    main()

