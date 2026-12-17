set -eu
rustc +1.95.0 -Vv
for profile in --release ""; do
    cargo +1.95.0 test --offline --locked $profile --manifest-path src/node115-checkpoint-discovery/Cargo.toml --lib --test discovery
    cargo +1.95.0 test --offline --locked $profile --manifest-path src/node115-db/Cargo.toml --lib --test checkpoint_home --test checkpoint_maintenance --test restore --test file_publication --test restore_publication
done
