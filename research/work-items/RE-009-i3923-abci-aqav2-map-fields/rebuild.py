"""Compile the quote-token harness with the observed wo key and a date/amount projection."""
from pathlib import Path
import os
import shutil
import subprocess
import sys

BASE = Path('research/work-items/RE-009-node115-abci-rmp-l1map-quote-token-status-serialize-field/probe')
root = Path(sys.argv[1])
probe = root/'probe'
if not probe.exists():
    shutil.copytree(BASE,probe,ignore=shutil.ignore_patterns('target'))
app = probe/'app/src/main.rs'
src = (BASE/'app/src/main.rs').read_text(encoding="utf-8") + '''
#[derive(Serialize)]
pub struct DayHistory { s: u64, r: f64, i: u64, a: bool }
'''
old = 'quote_token_to_status: L1Map<u64, QuoteTokenStatus>'
assert src.count(old)==2
for variant,key,k,v in [('key','ow','std::num::NonZeroI32','u64'),('narrow','wo','std::num::NonZeroI32','u32'),
                        ('history','h','std::num::NonZeroI32','DayHistory'),
                        ('history_key','x','std::num::NonZeroI32','DayHistory'),
                        ('base','wo','std::num::NonZeroI32','u64')]:
    app.write_text(src.replace(old,f'{key}: L1Map<{k}, {v}>'), encoding="utf-8")
    subprocess.run(['cargo','+1.95.0','build','--locked','--offline','--release','-j4','--target-dir',
                    root/'target','--manifest-path',probe/'Cargo.toml'],
                   env=dict(os.environ,RUSTFLAGS='-Csave-temps'),check=True)
    dest = root/variant
    dest.mkdir(exist_ok=True)
    shutil.copyfile(app,dest/'main.rs')
    for obj in (root/'target/release/deps').glob('app-*.rcgu.o'):
        shutil.copyfile(obj,dest/obj.name)
