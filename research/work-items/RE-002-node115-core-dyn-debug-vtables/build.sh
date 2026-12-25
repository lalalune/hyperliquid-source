set -eu
cd "$(dirname "$0")"
rustc +1.95.0 --edition 2021 --crate-type lib -C opt-level=3 -C codegen-units=1 --emit obj -o probe.o probe.rs
