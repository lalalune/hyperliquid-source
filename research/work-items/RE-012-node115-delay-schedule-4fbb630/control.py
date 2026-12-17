"""Compile a control without the tail duplication option, using a disposable build."""
from pathlib import Path
import os
import subprocess
import sys
from hashlib import sha256

sys.path.insert(0, 'research/work-items/RE-012-node115-delay-schedule-snapshot')
from verify import Elf, TARGET, TARGET_SHA256, compare, model_bodies, require

out = Path(sys.argv[1]).resolve()
env = dict(os.environ, CARGO_TARGET_DIR=str(out / 'target'), RUSTC_BOOTSTRAP='1',
           RUSTFLAGS='-Zshare-generics=no -Csave-temps')
subprocess.run(['cargo', '+1.95.0', 'rustc', '--manifest-path', 'node/Cargo.toml',
                '--bin', 'hl', '--release', '--offline', '--locked', '-j5', '-q', '--',
                '-Cllvm-args=-likely-branch-weight=12',
                '-Cllvm-args=-simplifycfg-branch-fold-threshold=0'],
               cwd=out / 'model', env=env, check=True)
data = TARGET.read_bytes()
require(sha256(data).hexdigest() == TARGET_SHA256, 'wrong ELF')
src = model_bodies(out / 'target/release/hl')['delay-schedule']
target = Elf(data).read(0x4fbb630, 976)
result = compare(target, src, 0x4fbb630)
print('Default tail duplication:', len(src), 'bytes', sha256(src).hexdigest(), result)
require(len(src) == 985 and result['aligned_equal_instructions'] == 210, 'control changed')
