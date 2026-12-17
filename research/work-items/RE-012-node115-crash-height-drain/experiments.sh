#!/usr/bin/env bash
# Rebuild the model with each spelling of the to_vec fallback and with other build settings; print the summaries.
# Usage: bash experiments.sh OUT
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$(mkdir -p "$1" && cd "$1" && pwd)
base='serde_json::to_vec(&record).unwrap_or_default()'
run() {
  (cd "$out/model" && RUSTC_BOOTSTRAP=1 RUSTFLAGS="-Zshare-generics=${SG:-no}" CARGO_TARGET_DIR="$out/target" cargo +${TC:-1.95.0} build --release --offline --locked -q 2>/dev/null)
  python3 -B "$here/verify.py" --model "$out/target/release/hl" --trial
}
for v in "$base" 'serde_json::to_string(&record).unwrap_or_default()' 'serde_json::to_vec(&record).ok().unwrap_or_default()' \
         'serde_json::to_vec(&record).unwrap_or(Vec::new())' 'match serde_json::to_vec(&record) { Ok(v) => v, Err(_) => Vec::new() }'; do
  rm -rf "$out/model"; cp -r "$here/model" "$out/model"
  python3 - "$out/model/node/src/node.rs" "$base" "$v" <<'EOF'
import sys
path, old, new = sys.argv[1:]
text = open(path).read()
assert text.count(old) == 1
open(path, 'w').write(text.replace(old, new))
EOF
  echo "variant: $v"; run
done
rm -rf "$out/model"; cp -r "$here/model" "$out/model"
echo 'variant: share-generics=yes'; SG=yes run || echo 'share-generics=yes: rejected by verify (body shape differs)'
for c in 3 16; do
  sed -i "s/^codegen-units = .*/codegen-units = $c/" "$out/model/Cargo.toml"
  echo "variant: codegen-units=$c"; run || echo "codegen-units=$c: rejected"
done
sed -i "s/^codegen-units = .*/codegen-units = 1/" "$out/model/Cargo.toml"
for l in false fat; do
  sed -i "s/^lto = .*/lto = $l/" "$out/model/Cargo.toml"
  echo "variant: lto=$l"; run || echo "lto=$l: rejected"
done
sed -i 's/^lto = .*/lto = "thin"/' "$out/model/Cargo.toml"
echo 'variant: rustc 1.94.1'; TC=1.94.1 run || echo 'rustc 1.94.1: rejected'
