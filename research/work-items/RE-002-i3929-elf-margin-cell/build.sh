set -eu
mkdir -p "$1"
rustc +1.95.0 --edition=2021 -C opt-level=3 -C overflow-checks=on -C lto=thin -C save-temps research/work-items/RE-007-node115-margin-resolver/probe.rs -o "$1/probe"
