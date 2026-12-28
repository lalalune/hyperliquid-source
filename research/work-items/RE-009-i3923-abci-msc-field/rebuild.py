"""Build the msc field in the locked quote-token probe."""
from pathlib import Path
import os
import shutil
import subprocess
import sys

BASE = Path('research/work-items/RE-009-node115-abci-rmp-l1map-quote-token-status-serialize-field/probe')
HERE = Path(__file__).resolve().parent
TOKEN = Path('research/work-items/RE-009-i3923-abci-aqav2-token')
root = Path(sys.argv[1])
probe = root/'probe'
if not probe.exists():
    shutil.copytree(BASE,probe,ignore=shutil.ignore_patterns('target'))
    vendor = Path('src/node115-risk-outcome-rmp/vendor/impl-serde-0.4.0').resolve()
    toml = probe/'app/Cargo.toml'
    toml.write_text(toml.read_text(encoding="utf-8").replace('[dependencies]',f'[dependencies]\nconst-hex="=1.14.0"\nimpl-serde={{path="{vendor}"}}'), encoding="utf-8")
    shutil.copyfile(TOKEN/'Cargo.lock',probe/'Cargo.lock')
if sys.argv[2:]==['--fetch']:
    subprocess.run(['cargo','+1.95.0','fetch','--locked','--manifest-path',probe/'Cargo.toml'],check=True)
    sys.exit(0)

app = probe/'app/src/main.rs'
src = (BASE/'app/src/main.rs').read_text(encoding="utf-8")
token = (TOKEN/'token.rs').read_text(encoding="utf-8") + (HERE/'misc.rs').read_text(encoding="utf-8")
src = src.replace('fn main() {',token+"""
fn main() {
    black_box(long0 as fn(&Long0,&str) -> anyhow::Result<()>);
    black_box(save_m0 as fn(&Parent0,&str) -> anyhow::Result<()>);
    black_box(save_m1 as fn(&Parent1,&str) -> anyhow::Result<()>);
    black_box(save_blob as fn(&Blob, &str) -> anyhow::Result<()>);
    black_box(save_token as fn(&Token, &str) -> anyhow::Result<()>);""")
for mode,old,new in [('key','scri: bool','scir: bool'),('type','scri: bool','scri: u64'),('base','','')]:
    app.write_text(src.replace(old,new) if old else src, encoding="utf-8")
    subprocess.run(['cargo','+1.95.0','build','--locked','--offline','--release','-j4','--target-dir',
                    root/'target','--manifest-path',probe/'Cargo.toml'],
                   env=dict(os.environ,RUSTFLAGS='-Csave-temps'),check=True)
    dest = root/mode
    dest.mkdir(exist_ok=True)
    shutil.copyfile(app,dest/'main.rs')
    for obj in (root/'target/release/deps').glob('app-*.rcgu.o'):
        shutil.copyfile(obj,dest/obj.name)
