set -euo pipefail
d=$(dirname "$0")
s=src/node115-event-context-id
export CARGO_TARGET_DIR=work/i3914/context
rustc -Vv
cargo -V
python3 -V
python3 -c 'import elftools; print(elftools.__version__)'
sha256sum "$s"/{dispatch.rs,paired.rs,lib.rs,tests/dispatch_115.rs,Cargo.lock} "$d"/../{verify.py,record-selector/trace.py}
python3 "$d/check.py"
rustfmt --edition 2021 --check --config skip_children=true "$s/dispatch.rs" "$s/tests/dispatch_115.rs"
for profile in dev release; do
    cargo test --offline --locked --quiet --manifest-path "$s/Cargo.toml" --profile "$profile" -- --test-threads=1
done
