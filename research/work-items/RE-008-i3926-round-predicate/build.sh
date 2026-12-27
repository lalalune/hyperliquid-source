#!/usr/bin/env bash
# Work only on a temporary copy of the existing round scanner.
set -euo pipefail
packet=$(realpath "$(dirname "$0")")
root=$PWD
out=$(realpath "$1")
probe=$out/research/work-items/round
mkdir -p "$probe"
ln -s "$root/src" "$out/src"
prior=research/work-items/RE-011-i3917-round-latency-retain
cp -R "$prior"/{base,cons,src,Cargo.toml} "$probe/"
cp "$packet/Cargo.lock" "$probe/"
cp "$packet/rounds.rs" "$probe/cons/src/"
cp "$packet/cross.rs" research/work-items/RE-008-i3926-round-latency/cases.tsv "$probe/cons/tests/"
cd "$probe"
printf '\n[profile.release.package.base]\ncodegen-units = 1\n' >>Cargo.toml
printf '\n[dev-dependencies]\nnode115-latency-ema-projection = { path = "../../../../src/node115-latency-ema-projection", default-features = false }\n' >>cons/Cargo.toml
cat "$packet/access.rs" >>base/src/lib.rs
sed -i 's/fn main() {/fn main() {base::cursor();/' src/main.rs
export CARGO_TARGET_DIR="$out/target"
flags=(-j2 --offline --locked --target x86_64-unknown-linux-gnu)
RUSTFLAGS='-Csave-temps -Clinker=true' cargo +1.95.0 rustc "${flags[@]}" --release --bin round-scan -- -Cllvm-args=-import-instr-limit=100
# The comparison objects above are never run.
cargo +1.95.0 test "${flags[@]}" -p cons --features model --test cross --test retain_model
