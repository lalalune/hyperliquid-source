#!/bin/bash
set -eu
s=src/node115-risk-settled-rmp
b=work/risk524
mkdir -p "$b"
cargo +1.95.0 test --manifest-path "$s/Cargo.toml" --offline --locked --release -j2 --target-dir "$b" >"$b/test.log" 2>&1
python3 - <<'PY'
from pathlib import Path
import shutil
for parent, name, file, needle, attr in [
    ('node115-db','rmp-0.8.14','encode/dec.rs','pub fn write_f64<W: RmpWrite>', 'always'),
    ('node-runtime','rmp-serde-1.3.0','encode.rs','    fn serialize_newtype_struct<T: ?Sized + serde::Serialize>', 'never'),
]:
    dest = Path('work/risk524') / name
    shutil.copytree(Path('src') / parent / 'vendor' / name, dest, dirs_exist_ok=True)
    path = dest / 'src' / file
    code = path.read_text()
    assert code.count(needle) == 1
    path.write_text(code.replace(needle, f'#[inline({attr})]\n' + needle))
PY
cargo +1.95.0 rustc --manifest-path "$s/Cargo.toml" --target-dir "$b" --release --offline --locked -j2 --bin risk_settled_rmp \
 --config 'patch.crates-io.rmp.path="work/risk524/rmp-0.8.14"' \
 --config 'patch.crates-io.rmp-serde.path="work/risk524/rmp-serde-1.3.0"' -- -C save-temps >"$b/hints.log" 2>&1
