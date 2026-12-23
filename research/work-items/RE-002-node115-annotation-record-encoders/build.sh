# Usage: bash build.sh OUT. Two independent builds, objects under OUT/{first,second}-named4.
# The source is the type library of RE-002-node115-trading-state-encoders. Its function `all` hands each type to seven
# writers; here only `rmp_serde::to_vec_named` is kept, and every crate is split into 4 codegen units.
set -eu
p=$(cd "$(dirname "$0")" && pwd); root=$(cd "$p/../../.." && pwd); mkdir -p "$1"; out=$(cd "$1" && pwd)
export RUSTFLAGS="-C save-temps" CARGO_INCREMENTAL=0 CARGO_PROFILE_RELEASE_CODEGEN_UNITS=4
m=$out/src
rm -rf "$m"; cp -r "$root/research/work-items/RE-002-node115-trading-state-encoders/harness" "$m"
sed -i "s#\"\.\./\.\./\.\./\.\./src/#\"$root/src/#; s#\"\.\./\.\./RE-#\"$root/research/work-items/RE-#" "$m/Cargo.toml"
sed -i "s#\"\.\./\.\./\.\./\.\./\.\./src/#\"$root/src/#" "$m/l/Cargo.toml"
python3 - "$m/l/src/body.rs" <<'PY'
import sys
s = open(sys.argv[1]).read().split('\n')
keep = [l for l in s if not l.startswith('    black_box((|x: &T') or 'to_vec_named' in l]
assert len(s) - len(keep) == 6
s = '\n'.join(keep)
for a, b in (('use std::{fs::File, hint::black_box, io::BufWriter};', 'use std::hint::black_box;'),
             ('use rmp_serde::{encode::Error, Serializer};', 'use rmp_serde::encode::Error;')):
    assert s.count(a) == 1
    s = s.replace(a, b)
open(sys.argv[1], 'w').write(s)
PY
t=x86_64-unknown-linux-gnu
for run in ${RUNS:-first second}; do
    d=$out/$run-named4; rm -rf "$d"; mkdir -p "$d"; rm -f "$out/$run-target/$t"/release/deps/*trading_state_encoders*
    cargo +1.95.0 build -q -j "${JOBS:-5}" --release --offline --target $t --manifest-path "$m/Cargo.toml" \
        --target-dir "$out/$run-target" -p trading_state_encoders_bin --features trading_state_encoders_bin/probes 2> "$d.log"
    # save-temps also leaves bitcode under *.o names; keep the ELF objects of the program.
    for o in "$out/$run-target/$t"/release/deps/*trading_state_encoders*.o; do
        case $o in *no-opt*) continue;; esac
        [ "$(head -c4 "$o" | tail -c3)" = ELF ] && cp "$o" "$d/"
    done
    rm -rf "$out/$run-target"
done
