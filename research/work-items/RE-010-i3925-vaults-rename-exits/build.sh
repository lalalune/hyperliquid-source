set -eu
p=$(dirname "$0")
d=research/work-items/RE-001-i3925-vaults-subaccount-modify-cleanup
out=$PWD/$1
mkdir -p "$out"
cp -R "$d/harness" "$out/harness"
python3 - "$out/harness/l1/src/sub_account.rs" "$p/lookup.rs" <<'PY'
from pathlib import Path
import sys
src, lookup = map(Path, sys.argv[1:])
text = src.read_text()
i = text.index('        let Some(sub_accounts)', text.index('    pub fn modify_sub_account('))
j = text.index('\n    }', i)
text = text[:i] + lookup.read_text().rstrip() + text[j:]
text = text.replace('action.name.as_deref()', 'action.name.as_ref()')
text = text.replace('self.validate_name(*master, name)?;', 'let name = name.as_str();\n            self.validate_name(*master, name)?;')
src.write_text(text)
config = src.parents[2]/'Cargo.toml'
config.write_text(config.read_text().replace('codegen-units = 256', 'codegen-units = 3'))
PY
export CARGO_INCREMENTAL=0 RUSTFLAGS='-C save-temps'
for n in 1 2; do
  cargo +1.95.0 build --release --offline --locked -j 5 --target x86_64-unknown-linux-gnu \
      --target-dir "$out/b$n" --manifest-path "$out/harness/Cargo.toml"
done
