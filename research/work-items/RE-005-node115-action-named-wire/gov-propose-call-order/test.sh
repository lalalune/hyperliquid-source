set -euo pipefail
p=research/work-items/RE-005-node115-action-named-wire/gov-propose-call-order
python3 -V
rustc -V
objdump --version | head -1
python3 "$p/probe.py" | diff - "$p/target.log"
for flags in '' '--release'; do
    cargo test --offline --locked --manifest-path src/action-wire/Cargo.toml --test gov_propose --test signing $flags
done
