set -euo pipefail
p=$(dirname "$0")
s=src/node115-digest-vote-admission
export CARGO_TARGET_DIR="$PWD/work/abci06/tests"
uname -sm
rustc +1.95.0 -V
cargo +1.95.0 -V
python3 -V
readelf --version | sed -n '1p'
sha256sum "$s"/{Cargo.toml,Cargo.lock,*.rs} src/node115-{digest-support-gate,staking-weight-comparison}/lib.rs src/node115-digest-reference-handoff/timer.rs
python3 "$p/verify.py"
bash "$p/probe.sh"
for mode in default release minimal; do
    case "$mode" in
        default) set -- ;;
        release) set -- --release ;;
        minimal) set -- --no-default-features ;;
    esac
    echo "$mode"
    cargo +1.95.0 test --locked --offline -j2 --manifest-path "$s/Cargo.toml" "$@" --quiet | grep '^test result:'
done
cargo +1.95.0 clippy --locked --offline -j2 --manifest-path "$s/Cargo.toml" --all-targets --quiet -- -D warnings
echo 'clippy OK'
