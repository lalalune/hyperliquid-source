"""RE-001 #3914. Rebuild the L1 tracker readers with source locations from node #115."""
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
BASE = runpy.run_path(str(HERE.parent/'RE-001-i3914-reader-operands-115/build.py'))
H, VENDOR, JSON = BASE['H'], BASE['VENDOR'], BASE['JSON']
SOURCE = {'sig': 'RE-010-node115-signature-tracker-json/harness',
          'sig2': 'RE-010-node115-signature-tracker-json/harness',
          'p02': 'RE-008-node115-vendored-p02-decoders/harness',
          'agent': 'RE-008-alt-state-type-decoders/harness/state'}


def stage(folder, tag, *, harness=None):
    source = HERE.parent/(harness or SOURCE[tag])
    dest = folder/tag
    shutil.copytree(source, dest, ignore=shutil.ignore_patterns('target'))
    for file in sorted(dest.rglob('Cargo.toml')):
        base = source/file.parent.relative_to(dest)
        text = re.sub(r'path = "((?:\.\./)+(?:src|research|RE-)[^"]*)"',
                      lambda m: f'path = "{(base/m[1]).resolve()}"', file.read_text())
        file.write_text(text)
    if tag.startswith('sig'):
        p05 = dest/'p05'
        H['stage']('p05-second', p05)
        file = dest/'Cargo.toml'
        old = H['ITEMS']/H['BUILDS']['p05-second'][0]/'l'
        file.write_text(file.read_text().replace(str(old), str(p05/'l')))
        for file in sorted((dest/'src').glob('*.rs')):
            text = file.read_text()
            for old, new in H['names']()['p05-second']:
                if old.isidentifier():
                    text = re.sub(r'\b'+re.escape(old)+r'\b', lambda _: new, text)
                else:
                    text = text.replace(old, new)
            file.write_text(text)
    if tag != 'p02':
        for file in sorted(dest.rglob('Cargo.toml')):
            text = file.read_text().replace(str(VENDOR/'serde_json-1.0.154'), str(JSON))
            file.write_text(text.replace('"=1.0.154"', '"=1.0.152"'))
        lock = dest/'Cargo.lock'
        if tag == 'agent':
            shutil.copyfile(HERE/'tracker.lock', lock)
            src = dest/'l/src/exch.rs'
            old = 'SeqMap(IndexMap::with_hasher(S::default()))'
            if src.read_text().count(old) != 1:
                raise ValueError('agent map defaults')
            src.write_text(src.read_text().replace(old, 'SeqMap(IndexMap::default())'))
        else:
            old = 'name = "serde_json"\nversion = "1.0.154"'
            lock.write_text(lock.read_text().replace(old, old.replace('154', '152')))
    return dest


def build(folder, tag, pointer=False, *, prepare=stage):
    dest = prepare(folder, tag)
    if pointer:
        src = dest/'l/src/lib.rs'
        visitor = (BASE['HERE']/'keep_io.rs').read_text()
        if tag == 'agent':
            anchor = 'pub fn exercise_all(b: &[u8]) {'
            extra = '    let _ = std::hint::black_box(rmp_serde::Deserializer::from_read_ref(b).deserialize_any(KeepIo));'
        else:
            anchor = '    let _ = std::hint::black_box((&mut de).deserialize_seq(de::IgnoredAny));'
            extra = '    let _ = std::hint::black_box((&mut de).deserialize_map(KeepIo));'
        text = src.read_text()
        if anchor not in text:
            raise ValueError('reader exercise')
        src.write_text(text.replace(anchor, anchor+'\n'+extra)+visitor)
    objects = folder/(tag+'.objects')
    objects.mkdir()
    vendor = {'serde_core': VENDOR/'serde_core-1.0.229', 'rmp-serde': VENDOR/'rmp-serde-1.3.0'}
    if tag != 'p02':
        vendor['serde_json'] = JSON
    flags = ['-Clinker='+str(BASE['NAMES']/'keep.sh'), '--cap-lints', 'allow', '--remap-path-prefix='+str(Path.home())+'=~']
    if tag == 'agent':
        flags.insert(1, '-Csymbol-mangling-version=v0')
        path = BASE['ROOT']/'src/node115-risk-spot-hold-reserve/vendor/hashbrown-0.15.2'
        flags.append(f"--remap-path-prefix={path}={BASE['TARGET_VENDOR']}/{path.name}")
    flags.extend(f"--remap-path-prefix={p}={BASE['TARGET_VENDOR']}/{lib}" for lib, p in vendor.items())
    target = folder/('agent-target' if tag == 'agent' else 'target')
    env = dict(os.environ, CARGO_TARGET_DIR=str(target), CARGO_INCREMENTAL='0',
               KEEP=str(objects), CARGO_ENCODED_RUSTFLAGS='\x1f'.join(flags))
    triple = H['TRIPLE']
    cmd = ['cargo', '+1.95.0']
    if tag != 'agent':
        cmd.extend(['--config', f'target.{triple}.jemalloc.rustc-cfg=["prefixed"]'])
    cmd.extend(['build', '--locked', '--offline', '--release', '--target', triple,
                '--manifest-path', str(dest/'Cargo.toml'), '-j3'])
    if tag == 'sig2':
        cmd.extend(['--features', 'second'])
    subprocess.run(cmd, env=env, check=True)
    if tag == 'agent' and not pointer:
        subprocess.run(['bash', str(HERE/'tracker_agents.sh'), str(folder)], cwd=BASE['ROOT'], check=True)


if __name__ == '__main__':
    folder = Path(sys.argv[1]).resolve()
    if len(sys.argv) == 2:
        for tag in SOURCE:
            build(folder, tag)
    else:
        # The second build changes only the two MessagePack drivers.
        original = Path(sys.argv[2]).resolve()
        for tag in ('sig', 'sig2', 'seq', 'owned', 'agentjson'):
            name = tag+'.objects'
            (folder/name).symlink_to(original/name, target_is_directory=True)
        for tag in ('p02', 'agent'):
            build(folder, tag, pointer=True)
