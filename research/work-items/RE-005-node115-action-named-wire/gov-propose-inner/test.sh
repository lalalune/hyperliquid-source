set -euo pipefail
d=research/work-items/RE-005-node115-action-named-wire/gov-propose-inner
a=src/action-wire
python3 -V
rustc -Vv
cargo -V
sha256sum "$a"/src/user{.rs,/msgpack.rs,/msgpack/governance.rs} "$a/tests/governance.rs" "$a/Cargo.lock"
python3 "$d/probe.py" | diff - "$d/target.log"
for flag in '' --release; do
    cargo test --offline --locked --manifest-path "$a/Cargo.toml" $flag
done
