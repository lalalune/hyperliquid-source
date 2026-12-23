set -eu
p=research/work-items/RE-005-node115-event-context-id
w=$1
sed '/^sed /,$d' "$p/record-utc/replay.sh" | sed '$a )' | bash -s -- "$w"
{
echo 'use chrono::NaiveDateTime; use std::time::Duration;'
echo "#[inline(never)]"
sed -n '/^pub fn duration_from_seconds/,/^}/p' src/node115-base/src/cadence.rs
sed -n '/^pub struct Sample/,/^}/p; /^impl std::ops::Add<f64>/,/^}/p' src/node115-base/src/time.rs
cat <<'RS'
#[inline(never)]
pub fn delayed(now: Sample) -> Sample { now + 0.1 }
RS
} > "$w/clock.rs"
cd "$w"
echo 'fn main(){std::hint::black_box(clock::duration_from_seconds as fn(f64)->std::time::Duration);std::hint::black_box(clock::delayed as fn(clock::Sample)->clock::Sample);}' >main.rs
deps=target/release/deps
rustc --edition 2021 -O -C overflow-checks=yes -C codegen-units=16 --crate-type rlib --crate-name clock clock.rs -L dependency=$deps --extern chrono=$(echo $deps/libchrono-*.rlib)
rustc --edition 2021 -O -C overflow-checks=yes -C lto=thin -C save-temps main.rs -L . -L dependency=$deps --extern clock=libclock.rlib -o linked
nm -SC linked | grep -E 'clock::delayed|duration_from_seconds|overflowing_add_signed|NaiveDate::add_days'
