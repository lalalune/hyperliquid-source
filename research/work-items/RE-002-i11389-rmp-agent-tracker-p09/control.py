"""Controls for the two build devices of the harness.

noflat: the harness without module flat (the serde(flatten) users of UnknownLengthCompound::from).
rmp814: the harness with rmp 0.8.14 in place of rmp 0.8.15.
Each copies the harness to DIR/<variant>/harness (repository-relative patch paths made absolute), changes it,
builds it with the flags of rebuild.py and prints how many of the targets of rebuild.EXPECT an equal compiled body
(outside relocations) still reaches.
"""
import importlib.util
import os
from pathlib import Path
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location('rmp_agent_tracker_rebuild', HERE / 'rebuild.py')
rebuild = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rebuild)


def variant(out, name):
    shutil.copytree(HERE / 'harness', out / 'harness', ignore=shutil.ignore_patterns('target'))
    for manifest in (out / 'harness/Cargo.toml', out / 'harness/l1/Cargo.toml', out / 'harness/util/Cargo.toml'):
        text = manifest.read_text().replace('"../../../../../src/', f'"{ROOT}/src/').replace('"../../../../src/', f'"{ROOT}/src/')
        if name == 'rmp814':
            text = text.replace('/src/node-runtime/vendor/rmp-0.8.15"', '/src/node115-db/vendor/rmp-0.8.14"')
        manifest.write_text(text)
    if name == 'noflat':
        main_rs = out / 'harness/l1/src/main.rs'
        text = main_rs.read_text()
        start = text.index('pub mod flat {')
        end = text.index('\npub fn anchor_all() {')
        anchor = '    black_box(flat::save as fn(&flat::Outer) -> Option<Vec<u8>>);\n'
        rebuild.require(anchor in text, 'flat anchor')
        main_rs.write_text(text[:start] + text[end:].replace(anchor, '', 1))
    env = dict(os.environ, CARGO_TARGET_DIR=str(out / 'target'), CARGO_INCREMENTAL='0',
               RUSTFLAGS=f'-C save-temps -C symbol-mangling-version=v0 --remap-path-prefix={ROOT}=/src -A warnings')
    env.pop('CARGO_BUILD_TARGET', None)
    locked = [] if name == 'rmp814' else ['--locked']
    subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--quiet', *locked, '-p', 'rmp_agent_tracker_l1',
                    '--manifest-path', str(out / 'harness/Cargo.toml')], check=True, env=env)
    return rebuild.Objects(out / 'target/release/deps')


def main():
    out = Path(sys.argv[1]).resolve()
    if out.exists() and any(sorted(out.iterdir())):
        raise SystemExit(f'{out} must be new or empty')
    image = rebuild.Image((ROOT / 'artifacts/node/115/hl-node').read_bytes())
    for name in ('noflat', 'rmp814'):
        objects = variant(out / name, name)
        reached = set()
        for symbol, (body, rows) in objects.functions.items():
            fields = [f for f, _ in rows]
            for start in rebuild.EXPECT:
                if len(body) == image.ends[start] - start and rebuild.compare(body, image.body(start), fields)['relocation_qualified']:
                    reached.add(start)
        print(f'control {name}: targets reached by an equal body', len(reached), 'of', len(rebuild.EXPECT))


if __name__ == '__main__':
    main()
