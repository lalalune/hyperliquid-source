set -eu
d="$PWD/work/$1"
cp -r research/work-items/RE-010-alt-trading-state-json-decoders/harness "$d"
sed -i "s|../../../../src/|$PWD/src/|g;s|../../RE-001-|$PWD/research/work-items/RE-001-|g" "$d/Cargo.toml"
sed -i 's|node-runtime/vendor/serde_json-|global-constants/vendor/serde_json-|g;s/1\.0\.154/1.0.152/g' "$d"/{Cargo.toml,Cargo.lock,b/Cargo.toml,l/Cargo.toml}
cat "$(dirname "$0")/context.rs" >>"$d/l/src/lib.rs"
sed -i '/pub fn exercise_all(b: .*{/a\    use_it::<Questions>(b);\n    std::hint::black_box(advance_outcomes as *const ());\n    use_it::<exch::SeqMap<exch::SettledOutcome, exch::SettledOutcomeSpec>>(b);' "$d/l/src/lib.rs"
vendor="$PWD/src/node115-risk-spot-hold-reserve/vendor"
json="$PWD/src/global-constants/vendor/serde_json-1.0.152"
sed -i 's/if map.insert(k, v).is_some() {/if let Some(previous) = map.insert(k, v) { drop(previous);/' "$d/l/src/exch.rs"
export RUSTFLAGS="--remap-path-prefix=$json=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json --remap-path-prefix=$vendor=/home/ubuntu/hl/code_Mainnet/z_vendor"
CARGO_INCREMENTAL=0 cargo +1.95.0 --config "profile.release.package.alt_trading_json_decode.codegen-units=12" rustc --offline --locked -j2 --manifest-path "$d/b/Cargo.toml" --features second --release --target-dir "$d/out" -- -Csave-temps -Clinker=true
