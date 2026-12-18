#!/usr/bin/env bash
set -eu
p=work/v28/probe
mkdir -p "$p"
test ! -e "$p/harness"
test ! -e "$p/core"
cp -r research/work-items/RE-002-node115-trading-state-encoders/harness "$p/"
cp -r src/node-runtime/vendor/serde_core-1.0.229 "$p/core"
sed -i '/^    fn collect_seq</i\    #[inline(always)]' "$p/core/src/ser/mod.rs"
sed -i 's@"../../RE-@"../../../../research/work-items/RE-@g;s@../../../../src/node-runtime/vendor/serde_core-1.0.229@../core@' "$p/harness/Cargo.toml"
lib="$p/harness/l/src/exch.rs"
sed -i '/all::<SubAccountTracker>();/a\    keep_tracker_writer();' "$lib"
sed -i 's/s.collect_seq(self.0.iter())/s.collect_seq(\&self.0)/;s/Serialize for SeqMap<K, V, S> { fn/Serialize for SeqMap<K, V, S> { #[inline(always)] fn/' "$lib"
cat >>"$lib" <<'RS'

fn keep_tracker_writer() {
    type Pretty<'a> = serde_json::Serializer<&'a mut Vec<u8>, serde_json::ser::PrettyFormatter<'a>>;
    std::hint::black_box(SubAccountTracker::serialize::<&'static mut Pretty<'static>>
        as fn(&SubAccountTracker, &'static mut Pretty<'static>) -> serde_json::Result<()>);
}
RS
for d in work/v28/{c32,repeat}; do
    RUSTFLAGS='-C save-temps' CARGO_PROFILE_RELEASE_CODEGEN_UNITS=32 \
      cargo +1.95.0 build -j3 --release --offline --locked --target x86_64-unknown-linux-gnu \
      --manifest-path "$p/harness/Cargo.toml" --target-dir "$d" -p trading_state_encoders_bin
done
