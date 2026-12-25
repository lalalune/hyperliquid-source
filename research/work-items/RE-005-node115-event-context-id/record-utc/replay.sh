set -eu
d=research/work-items/RE-005-node115-event-context-id
w=$1
mkdir -p "$w/src"
cp "$d/record-utc/clock.lock" "$w/Cargo.lock"
echo 'pub use chrono::Utc;' > "$w/src/lib.rs"
cat >"$w/Cargo.toml" <<'TOML'
[package]
name="clock-probe"
version="0.0.0"
edition="2021"
[dependencies]
chrono={version="=0.4.41",default-features=false,features=["clock"]}
[profile.release]
overflow-checks=true
codegen-units=16
[workspace]
TOML
(
RUSTFLAGS="-C embed-bitcode=yes" cargo build --offline --locked --release --manifest-path "$w/Cargo.toml"
sed '/^cd /,$d' "$d/record-callers/build.sh" | bash -s -- "$w"
cd "$w"
sed -i 's/Time, record:/chrono::DateTime<chrono::Utc>, record:/
 /^\/\/\/ Boundary for the GOT/,/^}/c pub use chrono::Utc;
 s/let now = now();/let now = Utc::now();/
 s/black_box(now as/black_box(Utc::now as/;s/now as fn() -> Time/now as fn() -> chrono::DateTime<chrono::Utc>/' events.rs
deps=target/release/deps
rustc --edition 2021 -O -C overflow-checks=yes -C codegen-units=256 --crate-type rlib --crate-name linked lib.rs --extern node115_event_context_permutation=libnode115_event_context_permutation.rlib -L dependency=$deps --extern chrono=$(echo $deps/libchrono-*.rlib)
rustc --edition 2021 -O -C overflow-checks=yes -C lto=thin -C save-temps main.rs -L . -L dependency=$deps --extern linked=liblinked.rlib -o linked
nm -SC linked | grep -E 'linked::(events::log_|events::record::event_hash)|Utc::now|from_num_days_from_ce_opt'
)
python3 "$d/record-callers/check.py" "$w"
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$d/record-token-failure" python3 "$d/record-utc/clock.py" "$w/linked"
