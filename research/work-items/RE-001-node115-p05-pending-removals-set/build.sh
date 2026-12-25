#!/usr/bin/env bash
# Usage: build.sh OUT [IMPORT_LIMIT] (default 60). Copies the RE-001-node115-state-json-readers harness to OUT/harness, makes its
# path dependencies absolute, changes AgentTracker.user_to_pending_agent_removals to
# SeqMap<User, BTreeSet<(Address, Time)>> (the type RE-001-node115-p05-state-drops found for #115) and builds it
# offline with that packet's settings (rustc 1.95.0, release, ThinLTO, -Csave-temps, v0 mangling) plus ThinLTO -import-instr-limit=IMPORT_LIMIT. Nothing runs.
set -euo pipefail
limit=${2:-60}
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
src="$root/research/work-items/RE-001-node115-state-json-readers/harness"
out=$(mkdir -p "$1" && cd "$1" && pwd)
rm -rf "${out:?}/harness" "$out/target"
cp -r "$src" "$out/harness"
sed -i "s|\.\./\.\./\.\./\.\./|$root/|g; s|\.\./\.\./RE-|$root/research/work-items/RE-|g" "$out/harness/Cargo.toml"
old='pub user_to_pending_agent_removals: exch::SeqMap<User, (Address, Time)>,'
new='pub user_to_pending_agent_removals: exch::SeqMap<User, std::collections::BTreeSet<(Address, Time)>>,'
grep -qF "$old" "$out/harness/l/src/trackers.rs"
sed -i "s|$old|$new|" "$out/harness/l/src/trackers.rs"
grep -qF "$new" "$out/harness/l/src/trackers.rs"
RUSTFLAGS="-Csave-temps -Csymbol-mangling-version=v0 -Cllvm-args=-import-instr-limit=$limit" CARGO_INCREMENTAL=0 \
    cargo +1.95.0 build --release --offline --locked --quiet --manifest-path "$out/harness/Cargo.toml" --target-dir "$out/target" 2>/dev/null
ls "$out"/target/release/deps/alt_state_decode_bin-*.alt_state_decode-*.rcgu.o.rcgu.o >/dev/null
