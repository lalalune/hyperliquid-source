"""Build the display-name sequence in the locked quote-token probe."""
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
    shutil.copytree('src/node-runtime/vendor/rmp-serde-1.3.0',root/'rmps')
    with (probe/'Cargo.toml').open('a') as f:
        f.write('\n[patch.crates-io]\nrmp-serde = { path = "../rmps" }\n')
    lock = probe/'Cargo.lock'
    parts = lock.read_text(encoding="utf-8").split('[[package]]')
    for i,sec in enumerate(parts):
        if sec.startswith('\nname = "rmp-serde"\n'):
            parts[i] = ''.join(s for s in sec.splitlines(True) if not s.startswith(('source =','checksum =')))
    lock.write_text('[[package]]'.join(parts), encoding="utf-8")
    enc = root/'rmps/src/encode.rs'
    s = enc.read_text(encoding="utf-8")
    for tag,hint in [('    fn serialize_element<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Self::Error> {\n        if let Some(buf) = &mut self.buf', 'never'),
                     ('    fn from(se: &Serializer<W, C>) -> Self {','always'),
                     ('    fn serialize_element<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Self::Error> {\n        match self.compound.as_mut()', 'never'),
                     ('    fn serialize_newtype_struct<T: ?Sized + serde::Serialize>', 'never')]:
        assert s.count(tag)==1
        s = s.replace(tag,f'    #[inline({hint})]\n'+tag)
    enc.write_text(s, encoding="utf-8")
if sys.argv[2:]==['--fetch']:
    subprocess.run(['cargo','+1.95.0','fetch','--locked','--manifest-path',probe/'Cargo.toml'],check=True)
    sys.exit(0)

app = probe/'app/src/main.rs'
src = (BASE/'app/src/main.rs').read_text(encoding="utf-8")
token = (TOKEN/'token.rs').read_text(encoding="utf-8") + (HERE/'display.rs').read_text(encoding="utf-8")
src = src.replace('fn main() {',token+"""
fn main() {
    black_box(save_names as fn(&DisplayNames,&str) -> anyhow::Result<()>);
    black_box(save_blob as fn(&Blob, &str) -> anyhow::Result<()>);
    black_box(save_token as fn(&Token, &str) -> anyhow::Result<()>);""")
assert src.count("Self::Large(i) => i.next()")==1
src = src.replace("Self::Large(i) => i.next()", "Self::Large(i) => next_tree(i)")
for mode,old,new in [
    ('stride','pub struct User([u8; 20]);','pub struct User([u8; 20], u64);'),
    ('hint','    #[inline]\n    fn size_hint(&self)', '    fn size_hint(&self)'),
    ('base','','')
]:
    assert not old or src.count(old)==1
    text = src.replace(old,new) if old else src
    app.write_text(text, encoding="utf-8")
    subprocess.run(['cargo','+1.95.0','build','--locked','--offline','--release','-j3','--target-dir',
                    root/'target','--manifest-path',probe/'Cargo.toml'],
                   env=dict(os.environ,RUSTFLAGS='-Csave-temps'),check=True)
    dest = root/mode
    dest.mkdir(exist_ok=True)
    shutil.copyfile(app,dest/'main.rs')
    for obj in (root/'target/release/deps').glob('app-*.rcgu.o'):
        shutil.copyfile(obj,dest/obj.name)
