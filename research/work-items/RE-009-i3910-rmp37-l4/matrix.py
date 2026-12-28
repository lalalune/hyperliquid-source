"""Prepare or build the four small variants of the public Info request reader."""
import argparse
import hashlib
from pathlib import Path
import shutil
import subprocess

here = Path(__file__).resolve().parent
args = argparse.ArgumentParser(description=__doc__)
args.add_argument('source', type=Path, help='src/hl-node/src/info_request.rs before or after this change')
args.add_argument('out', type=Path, help='private scratch directory')
args.add_argument('--libs', type=Path, nargs=4, help='serde, serde_json, info_api, node115_nonce_key_decode rlibs')
opt = args.parse_args()
p = opt.out.resolve()
p.mkdir(parents=True, exist_ok=True)
shutil.copyfile(here/'harness.rs', p/'harness.rs')
shutil.copyfile(here/'tests.rs', p/'test.rs')
name = 'pub enum FileSnapshot'
alias = '''
// Keep the public spelling while deriving the #115 Serde diagnostics
// at 0x1fba1de and 0x1fbaa6f from the recorded Rust type name.
pub use FileSnapshotRequest as FileSnapshot;
'''
field = '        coin: Option<String>,'
default = '        #[serde(default)]\n'+field
after = opt.source.read_text(encoding="utf-8")
before = after.replace(name+'Request {', name+' {', 1).replace(alias, '', 1).replace(default, field, 1)
log = (here/'rust.log').read_text(encoding="utf-8")
libraries = ['serde', 'serde_json', 'info_api', 'node115_nonce_key_decode']
for kind in ['before', 'diagnostic', 'default', 'after']:
    source = before
    if kind in ['default', 'after']:
        source = source.replace(field, default, 1)
    if kind in ['diagnostic', 'after']:
        source = source.replace(name+' {', name+'Request {', 1).replace(
            '\nmacro_rules! requests {', alias+'\nmacro_rules! requests {', 1)
    digest = hashlib.sha256(source.encode()).hexdigest()
    if digest+'  subject.rs' not in log.split('Mode '+kind+'\n')[1].split('Mode ')[0]:
        raise ValueError('unexpected reader snapshot '+kind)
    print(kind, digest, flush=True)
    (p/'subject.rs').write_text(source, encoding="utf-8")
    if opt.libs:
        external = []
        for key, lib in zip(libraries, opt.libs, strict=True):
            external.extend(['-L', 'dependency='+str(lib.resolve().parent), '--extern', f'{key}={lib.resolve()}'])
        subprocess.run(['rustc', '+1.95.0', '--edition=2024', '--test', '-A', 'dead_code', '--crate-name',
                        'info_check', '-C', 'debuginfo=0', '-C', 'codegen-units=1', '-C', 'strip=debuginfo',
                        *external, '-o', 'test_info', 'harness.rs'], cwd=p, check=True)
        result = subprocess.run(['./test_info', '--test-threads=1', '--nocapture'], cwd=p,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        print(result.stdout)
        expected = {'before': 2, 'diagnostic': 1, 'default': 1, 'after': 0}[kind]
        if result.returncode != (101 if expected else 0) or f'{4-expected} passed; {expected} failed' not in result.stdout:
            raise ValueError('unexpected test result '+kind)
