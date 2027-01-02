"""Control for the one build device of the harness.

onename: the harness without the two Stamp newtype uses, so the FallibleWriter instance of serialize_newtype_struct
is only called with the constant name "Time". (The Vec<u8> struct-map instance keeps a runtime name through the
anchor call with black_box("Time"), so the two Vec targets are expected to stay reached.)
It copies the harness to DIR/onename/harness (repository-relative patch paths made absolute), changes it, builds it
with the flags of rebuild.py and prints how many of the targets of rebuild.EXPECT an equal compiled body (outside
relocations) still reaches.
"""
import importlib.util
import os
from pathlib import Path
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location('rmp_time_nonce_rebuild', HERE / 'rebuild.py')
rebuild = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rebuild)


def variant(out, name):
    shutil.copytree(HERE / 'harness', out / 'harness', ignore=shutil.ignore_patterns('target'))
    for manifest in (out / 'harness/Cargo.toml', out / 'harness/l1/Cargo.toml'):
        text = manifest.read_text().replace('"../../../../../src/', f'"{ROOT}/src/').replace('"../../../../src/', f'"{ROOT}/src/')
        manifest.write_text(text)
    main_rs = out / 'harness/l1/src/main.rs'
    text = main_rs.read_text()
    anchor = '    black_box(rmp_serde::to_vec_named(&(black_box(Stamp(NaiveDateTime::MIN)), 1u8)).ok());\n'
    rebuild.require(anchor in text, 'Stamp anchor')
    vec = ("    let mut se = rmp_serde::Serializer::new(Vec::new()).with_struct_map();\n"
           "    black_box(black_box(Stamp(NaiveDateTime::MIN)).serialize(&mut se).ok());\n"
           "    black_box(se.into_inner());\n")
    rebuild.require(vec in text, 'Stamp Vec anchor')
    main_rs.write_text(text.replace(anchor, '', 1).replace(vec, '', 1))
    env = dict(os.environ, CARGO_TARGET_DIR=str(out / 'target'), CARGO_INCREMENTAL='0',
               RUSTFLAGS=f'-C save-temps -C symbol-mangling-version=v0 --remap-path-prefix={ROOT}=/src -A warnings')
    env.pop('CARGO_BUILD_TARGET', None)
    subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--quiet', '--locked', '-p', 'rmp_time_nonce_l1',
                    '--manifest-path', str(out / 'harness/Cargo.toml')], check=True, env=env)
    return rebuild.Objects(out / 'target/release/deps')


def main():
    out = Path(sys.argv[1]).resolve()
    if out.exists() and any(sorted(out.iterdir())):
        raise SystemExit(f'{out} must be new or empty')
    image = rebuild.Image((ROOT / 'artifacts/node/115/hl-node').read_bytes())
    for name in ('onename',):
        objects = variant(out / name, name)
        reached = set()
        for symbol, (body, rows) in objects.functions.items():
            fields = [f for f, _ in rows]
            for start in rebuild.EXPECT:
                if len(body) == image.ends[start] - start and rebuild.compare(body, image.body(start), fields)['relocation_qualified']:
                    reached.add(start)
        print(f'control {name}: targets reached by an equal body', len(reached), 'of', len(rebuild.EXPECT), sorted(hex(a) for a in reached))


if __name__ == '__main__':
    main()
