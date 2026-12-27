#!/bin/sh
set -eu
p=$(dirname "$0")

export RUSTUP_TOOLCHAIN=1.95.0
rustc --version
tmp=$(mktemp -d)
python3 -B "$p/replay.py" > "$tmp/replay.log"
cmp "$p/offline.log" "$tmp/replay.log"
build() {
    rustc --edition=2021 --crate-type lib --target x86_64-unknown-linux-gnu --emit=obj -Copt-level=3 "$1" -o "$2"
}
build "$p/decimal.rs" "$tmp/first.o"
build "$p/decimal.rs" "$tmp/second.o"
cmp "$tmp/first.o" "$tmp/second.o"
python3 -B -c 'import hashlib,sys; print("two equal objects",hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$tmp/first.o"
sed 's/0x346dc5d63886594b/0x346dc5d63886594a/' "$p/decimal.rs" > "$tmp/negative.rs"
if build "$tmp/negative.rs" "$tmp/negative.o" 2>"$tmp/error"; then
    exit 1
fi
grep -F 'error[E0080]: evaluation panicked: assertion failed: buf[cursor]' "$tmp/error"
