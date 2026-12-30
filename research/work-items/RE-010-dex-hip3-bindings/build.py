"""Build the MIT dispatch probe with both codec vendor prefixes remapped."""
import os
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path.cwd()
HARNESS = ROOT/'research/work-items/RE-007-node115-dex-registry-identity-batch-10/harness'


def build(tmp):
    vendor = ROOT/'src/global-constants/vendor/serde_json-1.0.152'
    probe = tmp/'harness'
    shutil.copytree(HARNESS,probe)
    for path in ('Cargo.lock','Cargo.toml','l/Cargo.toml'):
        f = probe/path
        f.write_text(f.read_text(encoding="utf-8").replace('node-runtime/vendor/serde_json','global-constants/vendor/serde_json')
                     .replace('1.0.154','1.0.152'), encoding="utf-8")
    dex = probe/'l/src/dex.rs'
    src = dex.read_text(encoding="utf-8")
    keep = '    std::hint::black_box(core::ptr::drop_in_place::<serde_json::Error> as unsafe fn(*mut serde_json::Error));'
    assert src.count('    run_json(b);')==1
    dex.write_text(src.replace('    run_json(b);','    run_json(b);\n'+keep), encoding="utf-8")
    flags = ['-C','save-temps','-C','symbol-mangling-version=v0','-C','llvm-args=-import-instr-limit=70',
             f'--remap-path-prefix={vendor}=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json',
             f'--remap-path-prefix={ROOT}/src/node-runtime/vendor/rmp-serde-1.3.0=/home/ubuntu/hl/code_Mainnet/z_vendor/rmp-serde']
    env = dict(os.environ,CARGO_NET_OFFLINE='true',CARGO_TARGET_DIR=str(tmp),
               CARGO_ENCODED_RUSTFLAGS='\x1f'.join(flags))
    subprocess.run(['cargo','+1.95.0','build','--config',
                    'profile.release.package.alt_state_decode.codegen-units=24',
                    '--release','--offline','--locked','-j5'],cwd=probe,env=env,check=True)


if __name__ == '__main__':
    dest, = sys.argv[1:]
    build((ROOT/'work'/dest/'build').resolve())
