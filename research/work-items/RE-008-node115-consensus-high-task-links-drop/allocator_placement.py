"""Test upstream allocator placement; generated control sources stay in work/."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import verify as probe
import unwind

def run():
    root = probe.OUT / 'allocator-control'
    (root / 'src').mkdir(parents=True, exist_ok=True)
    (root / 'up/src').mkdir(parents=True, exist_ok=True)
    allocator = '#[global_allocator]\nstatic ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;\n'
    main = (probe.HERE / 'src/main.rs').read_text()
    assert allocator in main
    manifest = (probe.HERE / 'Cargo.toml').read_text()
    manifest = manifest.replace('../../../src/', str(probe.ROOT / 'src') + '/')
    upstream = (probe.HERE / 'up/src/lib.rs').read_text().replace('../../../RE-008-node115-consensus-identity-batch-18/source/messages.rs', str(probe.HERE.parent / 'RE-008-node115-consensus-identity-batch-18/source/messages.rs'))
    sources = {'src/main.rs': main.replace(allocator, ''), 'Cargo.toml': manifest,
               'up/src/lib.rs': upstream + '\n' + allocator,
               'up/Cargo.toml': (probe.HERE / 'up/Cargo.toml').read_text() + 'tikv-jemallocator="=0.6.0"\n'}
    for name, content in sources.items():
        (root/name).write_text(content)
    with tempfile.TemporaryDirectory(prefix='consensus-high-allocator-home-') as home:
        env = dict(os.environ, CARGO_HOME=home, CARGO_TARGET_DIR=str(root/'target'),
                   RUSTFLAGS='-C link-arg=-Wl,--emit-relocs')
        subprocess.run(['cargo','+1.95.0','generate-lockfile','--offline','--manifest-path',str(root/'Cargo.toml')], env=env, check=True)
        subprocess.run(['cargo','+1.95.0','build','--release','--offline','--locked','--manifest-path',str(root/'Cargo.toml')], env=env, check=True)
    data = (root/'target/release/task-links-drop').read_bytes()
    _, va, body, relocs = probe.extract(data)
    result = dict(source_sha256={k:probe.digest(v.encode()) for k,v in sources.items()},
                  target_sha256=probe.reader.TARGET_SHA256, elf_sha256=probe.digest(data),
                  body=body.hex(), relocations=relocs, frame=unwind.encoded(unwind.Image(data).frame(va)),
                  comparison=probe.compare(body,probe.reader.va_bytes(probe.reader.target_data(),probe.START,123),relocs))
    return result
if __name__ == '__main__':
    result=run()
    (probe.HERE/'allocator-placement.json').write_text(json.dumps(result,indent=2, sort_keys=True)+'\n')
    print(json.dumps(result['comparison'],indent=2, sort_keys=True))
