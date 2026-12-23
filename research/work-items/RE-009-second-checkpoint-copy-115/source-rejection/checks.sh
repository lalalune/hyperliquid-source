set -eu
q=$(dirname "$0")
bash "$q/../guarded-preflight/checks.sh"
bash "$q/../guarded-preflight/run.sh"
python3 -B research/work-items/RE-009-i3910-db-home-maintenance-restore-emulation-115/verify.py --check
for f in '' --release; do
    cargo test --manifest-path src/node115-db/Cargo.toml --offline --locked $f --test db_home_maintenance_restore_emulation_115 --test file_publication --test checkpoint_overwrite_failure --test batch_flush_failure --lib
done
echo complete
