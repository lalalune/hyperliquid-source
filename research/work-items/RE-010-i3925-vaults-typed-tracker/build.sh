#!/usr/bin/env bash
set -euo pipefail
out=work/v26
for variant in typed control; do
    dir="$out/$variant/harness"
    mkdir -p "$out/$variant"
    test ! -e "$dir"
    cp -r research/work-items/RE-002-node115-trading-state-encoders/harness "$dir"
    sed -i 's@"../../RE-@"../../../../research/work-items/RE-@g' "$dir/Cargo.toml"
    lib="$dir/l/src/exch.rs"
    sed -i '/all::<SubAccountTracker>();/a\    keep_tracker_writer();' "$lib"
    cat >>"$lib" <<'RS'

fn keep_tracker_writer() {
    type Pretty<'a> = serde_json::Serializer<&'a mut Vec<u8>, serde_json::ser::PrettyFormatter<'a>>;
    std::hint::black_box(SubAccountTracker::serialize::<&'static mut Pretty<'static>>
        as fn(&SubAccountTracker, &'static mut Pretty<'static>) -> serde_json::Result<()>);
}
RS
    jobs=2
    runs=(3)
    if [ "$variant" = typed ]; then
        sed -i 's/s.collect_seq(self.0.iter())/s.collect_seq(\&self.0)/' "$lib"
        jobs=3
        runs=(1 2)
    fi
    for i in "${runs[@]}"; do
        RUSTFLAGS='-C save-temps' CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 \
          cargo +1.95.0 build -j"$jobs" --release --offline --locked --target x86_64-unknown-linux-gnu \
          --manifest-path "$dir/Cargo.toml" --target-dir "$out/e$i" -p trading_state_encoders_bin
    done
done
