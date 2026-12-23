set -euo pipefail
p=research/work-items/RE-009-second-checkpoint-copy-115
rustc -Vv
cargo -V
python3 -V
bash "$p/restore-unwrapping/replay.sh" | diff - "$p/restore-unwrapping/comparison.log"
bash "$p/restore-fatal-sites/target.sh" | diff - "$p/restore-fatal-sites/target.log"
python3 -B "$p/restore-fatal-sites/check.py"
python3 -B "$p/restore-fatal-sites/mutations.py"
bash "$p/source-rejection/run.sh"
bash "$p/source-rejection/checks.sh"
for flag in '' --release; do
    cargo test --manifest-path src/node115-db/Cargo.toml --offline --locked $flag
done
echo PASS
