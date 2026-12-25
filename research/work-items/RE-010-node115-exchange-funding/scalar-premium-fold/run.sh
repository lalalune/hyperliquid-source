set -eu
d=research/work-items/RE-010-node115-exchange-funding/scalar-premium-fold
s=src/node115-funding-read-reset
w=work/i3919
b=artifacts/node/115/hl-node
mkdir -p "$w"
sha256sum "$b" "$s"/{lib,producer}.rs
rustc -V
python3 -V
objdump --version | head -1
objdump -d -Mintel --start-address=0x24e5d00 --stop-address=0x24e5f87 "$b" | sed 's/ *$//' > "$w/fold.asm"
for profile in debug release; do
    flag=
    if test "$profile" = release; then flag=--release; fi
    cargo build --offline --locked --manifest-path "$s/Cargo.toml" --target-dir "$w" $flag
    rustc --edition 2024 "$d/probe.rs" -L dependency="$w/$profile/deps" --extern node115_funding_read_reset="$w/$profile/libnode115_funding_read_reset.rlib" -o "$w/$profile/probe"
done
python3 "$d/replay.py"
