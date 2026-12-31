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
    cli.add_argument('--decimal-release', required=True, type=Path)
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
    capture = out / 'capture.py'
    capture.write_bytes((HERE / 'capture.py').read_bytes())
    capture.chmod(0o755)
    decimal = args.decimal_release.resolve()
    decfp, = (decimal/'.fingerprint').glob(MATRIX + 'lib-*/lib-' + MATRIX + 'lib.json')
    dec = resolve(decimal, json.loads(decfp.read_bytes()))
    pinned(HERE/'itoa11.lock', 'cd0f92c81d607d63d18884c2e1b1b2f035955a21bd29011f3d57b0347a325fb7')
    for choice, version, directory in [(dec, '1.0.11', decimal), (links, '1.0.19', release)]:
        item = choice['serde_json']
        sub = item.stem[3:]
        metadata = json.loads((directory/'.fingerprint'/sub/'lib-serde_json.json').read_bytes())
        itoa = resolve(directory, metadata)['itoa']
        dep = (directory/'deps'/(itoa.stem[3:]+'.d')).read_text(encoding="utf-8")
        require('/itoa-'+version+'/src/lib.rs' in dep, 'itoa version')
        print(itoa.name, version, digest(itoa.read_bytes()), flush=True)
    api = pinned(base/'RE-011-i3921-info-api-json-serializers-wave2-115/src/lib.rs',
                 '788f06b8e50032361e4178ba07ddc77b5ab52ca3cfea5aaf4f84ae2ee7ca4c57')
    web = pinned(base/'RE-011-i3921-info-api-web-data2-wave3-115/src/lib.rs',
                 '7131a00ed7fb1b7cea78e31d6ec6193e602f159d67381f9a4175ee3d404294d7')
    # Keep the public witness crate as-is except for concrete vector elements.
    web = web.replace(b'pub open_orders: Vec<TagB>', b'pub open_orders: Vec<crate::FrontendOpenOrder>')
    web = web.replace(b'Vec<TagC>', b'Vec<crate::PerpAssetCtxApi>')
    for variant in ('decimal', 'split', 'wrong', 'current'):
        work = out / variant
        work.mkdir()
        env = dict(os.environ, CAPTURE_OBJECTS=str(work / 'objects'))
        options = ['--crate-type=rlib', '-Clinker-plugin-lto', '-Cembed-bitcode=no',
                   '-Csymbol-mangling-version=v0']
        directory, selected = (release, links) if variant == 'current' else (decimal, dec)
        extra = ['-L', 'dependency=' + str(release/'deps')] if variant != 'current' else []
        probe = {k: lib for k, lib in selected.items() if k in ('serde', 'serde_json')}
        code = pinned(HERE/'typed.rs', '901d14cb4cb62494327108b0927446de4d669dd9856bed048938ead47032290d').decode()
        model = web
        if variant == 'split':
            marker = '#[inline(never)]\npub fn exercise()'
            require(code.count(marker)==1, 'inlining control')
            code = code.replace(marker, 'pub fn exercise()')
        if variant == 'wrong':
            field = '    tokens: Vec<SpotToken>,'
            require(code.count(field)==1 and web.count(b'serialize_field("openOrders"')==1, 'keys')
            code = code.replace(field,'    #[serde(rename = "tokenx")]\n'+field)
            model = web.replace(b'serialize_field("openOrders"', b'serialize_field("openOrderx"')
        src = work/'typed.rs'
        src.write_text(code, encoding="utf-8")
        (work/'api.rs').write_bytes(api)
        (work/'web.rs').write_bytes(model)
        extra.extend(['--remap-path-prefix='+str(out)+'=/projection',
                      '--remap-path-prefix='+str(HERE)+'=/writer'])
        compile_one(directory, 'typed', src, probe, options+extra, work, env)
        binary = {'typed': work/'libtyped.rlib', 'tikv_jemallocator': links['tikv_jemallocator']}
        opts = ['-Clto=thin', '-Csymbol-mangling-version=v0', '-Clinker=' + str(capture)]
        compile_one(directory, 'field', HERE / 'main.rs', binary, opts+extra, work, env)


if __name__ == '__main__':
    main()

