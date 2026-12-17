#!/usr/bin/env bash
# Rebuild the model with each spelling of the key conversion and print the comparison summary.
# Usage: bash experiments.sh OUT
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$(mkdir -p "$1" && cd "$1" && pwd)
base='::std::str::FromStr::from_str(s).unwrap()'
for v in "$base" 's.to_owned()' 's.to_string()' 'String::from(s)' 's.into()' '<String as ::std::str::FromStr>::from_str(s).unwrap()'; do
  rm -rf "$out/model"; cp -r "$here/model" "$out/model"
  python3 - "$out/model/hl/src/hl_node.rs" "$base" "$v" <<'EOF'
import sys
path, old, new = sys.argv[1:]
text = open(path).read()
needle = 'value_of("key").map(|s| ' + old + ')'
assert text.count(needle) == 1
open(path, 'w').write(text.replace(needle, 'value_of("key").map(|s| ' + new + ')'))
EOF
  (cd "$out/model" && CARGO_TARGET_DIR="$out/target" cargo +1.95.0 build --release --offline --locked -q 2>/dev/null)
  echo "variant: $v"
  python3 -B "$here/verify.py" --model "$out/target/release/hl" --trial
done
