#!/bin/sh
# Control: the same harness without serde_json preserve_order. Prints the sizes of every
# Ipv4Addr::serialize instance; no 326-byte instance writes the Value::String niche tag then.
set -eu
ROOT=$(cd "$(dirname "$0")/../../.." && pwd)
P=$ROOT/research/work-items/RE-002-node115-p19-json-value-ipv4
T=$(mktemp -d)
trap "rm -rf $T" EXIT
for mode in with without; do
  mkdir -p $T/$mode/h
  cp -r $P/harness/src $P/harness/Cargo.lock $T/$mode/h/
  sed "s|path = \"\.\./|path = \"$P/harness/../|g" $P/harness/Cargo.toml > $T/$mode/h/Cargo.toml
  if [ $mode = without ]; then
    sed -i "s/, .preserve_order.//" $T/$mode/h/Cargo.toml
  fi
  CARGO_TARGET_DIR=$T/$mode/t cargo +1.95.0 build --release --offline --quiet --bin jv \
    --target x86_64-unknown-linux-gnu --manifest-path $T/$mode/h/Cargo.toml
  echo "$mode preserve_order:"
  nm -S $T/$mode/t/x86_64-unknown-linux-gnu/release/jv | grep "Ipv4Addr\$GT\$9serialize" | \
    awk "{print \$2}" | sort | uniq -c | while read n s; do echo "  $n x $((0x$s)) bytes"; done
done
