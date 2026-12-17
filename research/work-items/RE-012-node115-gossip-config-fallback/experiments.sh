#!/usr/bin/env bash
# Rebuild the model with single-change variants and print each verify.py summary (negative controls included).
# Usage: bash experiments.sh OUT
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$(mkdir -p "$1" && cd "$1" && pwd)
vm="$here/model.variant"  # sibling of model/ so the relative vendor paths resolve
trap 'rm -rf "$vm"' EXIT
run() {
  (cd "$vm" && RUSTC_BOOTSTRAP=1 RUSTFLAGS="-Zshare-generics=no" CARGO_TARGET_DIR="$out/target" cargo +1.95.0 build --release --offline --locked -q 2>/dev/null) || { echo 'build failed'; return 0; }
  python3 -B "$here/verify.py" --model "$out/target/release/hl" --trial || echo 'rejected by verify'
}
variant() {
  rm -rf "$vm"; cp -r "$here/model" "$vm"
  python3 - "$vm/$1" "$2" "$3" <<'EOF'
import sys
path, old, new = sys.argv[1:]
text = open(path).read()
assert text.count(old) == 1, old
open(path, 'w').write(text.replace(old, new))
EOF
  echo "variant: $4"; run
}
rm -rf "$vm"; cp -r "$here/model" "$vm"; echo 'variant: committed model'; run
for c in 1 2 3 8; do
  variant Cargo.toml 'codegen-units = 4' "codegen-units = $c" "codegen-units=$c"
done
variant ext/src/lib.rs '#[repr(C)]
pub struct Holder' 'pub struct Holder' 'Holder without repr(C) (rustc moves version after tracker)'
variant ext/src/lib.rs 'pub hook: Option<Box<dyn std::any::Any + Send + Sync>>,' 'pub hook: Option<(Box<u64>, u64)>,' 'Tracker drop cannot unwind (16-byte Option<(Box<u64>, u64)> instead of Box<dyn Any>)'
variant node/src/gossip_config.rs 'chrono::Utc::now().naive_utc().format(' 'chrono::Utc::now().format(' 'DateTime<Utc>::format (offset string built, off = Some)'
variant node/src/gossip_config.rs 'ext::load_gossip_config(chain, None)' 'ext::load_gossip_config(chain, Default::default())' 'None spelled Default::default()'
variant node/src/gossip_config.rs 'Arc::new(RwLock::new(Holder' 'Arc::from(RwLock::new(Holder' 'Arc::from instead of Arc::new'
