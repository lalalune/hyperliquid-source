#!/bin/bash
# the vault harnesses with the checked arithmetic in the files and lines of #115; V=plain: without #[inline]
python3 -B $W/RE-001-node115-vaults-operand-content/logic/repair.py $T/logic
[ "${V:-}" = plain ] && find $T/logic -path '*qtys*' -name '*.rs' | xargs sed -i 's/^ *#\[inline\]$//'
for h in ${LG:-$(ls $T/logic)}; do
  CARGO_TARGET_DIR=$PWD/$O/$h cargo build --release --offline --target x86_64-unknown-linux-gnu --manifest-path $T/logic/$h/Cargo.toml
done
rm -rf $T/logic
