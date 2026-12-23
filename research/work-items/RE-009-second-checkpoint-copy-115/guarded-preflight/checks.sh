set -e
for v in second-checkpoint-copy-115/verify node115-checkpoint-probes/verify_probes node115-restore-metadata/verify_restore_metadata node115-restore-publication-staging/verify; do
echo "$v"
python3 -B research/work-items/RE-009-$v.py
done
for f in '' --release; do
cargo test --manifest-path src/node115-db/Cargo.toml --offline --locked $f --test checkpoint_backup --test restore --test restore_publication
done
echo passed
