set -eu
export CARGO_BUILD_JOBS=4
RUSTFLAGS='-C save-temps' CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu --manifest-path research/work-items/RE-002-node115-trading-state-encoders/harness/Cargo.toml --target-dir "${1:?target directory}" -p trading_state_encoders_bin
