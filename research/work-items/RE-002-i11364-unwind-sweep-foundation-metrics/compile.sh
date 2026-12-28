#!/usr/bin/env bash
# RE-001 #3906 / RE-002 #11364. Local probe only. Never run the node.
set -euo pipefail
here=$(dirname "$0")
items=$(dirname "$here")
out=$1
h=$2
d=$3
limit=$4
mkdir -p "$out"
source_dir=$items/RE-012-node115-json-line-writer/probe/base/src
export METRIC_MODELS
METRIC_MODELS=$(realpath "$out")/metrics.rs
# Retain the serializer, vector growth and shared I/O error destructor.
{
    echo 'use chrono::NaiveDateTime;'
    sed -n '/^\/\/\/ A second unit/,/^}/p' "$source_dir/metrics.rs"
    sed -e '/drop_in_place/d' -e 's/use crate::records::{frame, renew};/use crate::records::frame;/' \
        "$items/RE-001-node115-metric-frames/metrics_extra.rs"
    echo 'use crate::liner::Liner;'
    sed -n '/^\/\/\/ Another generic/,/^}/p' "$source_dir/records.rs"
} >"$METRIC_MODELS"
flags=(--edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ldependency="$d" -Ldependency="$h"
       --out-dir "$out" --extern "chrono=$(echo "$h"/libchrono-*.rlib)")
rustc +1.95.0 "${flags[@]}" -Ccodegen-units=1 --crate-name support --crate-type=rlib \
    -A dead_code "$items/RE-001-node115-foundation-stream-write/support.rs"
for lib in serde serde_json tikv_jemallocator; do
    flags+=(--extern "$lib=$(echo "$d"/lib"$lib"-*.rlib)")
done
rustc +1.95.0 "${flags[@]}" --extern anyhow="$(echo "$h"/libanyhow-*.rlib)" \
    --extern support="$out/libsupport.rlib" -Clto=thin -Cllvm-args=-threads=2 \
    -Ccodegen-units=5 --crate-name base -Csave-temps -Cllvm-args=-import-instr-limit="$limit" "$here/probe.rs"
if [[ $limit == 55 ]]; then
    rustc +1.95.0 "${flags[@]}" --extern anyhow="$(echo "$h"/libanyhow-*.rlib)" \
        --extern support="$out/libsupport.rlib" --test --crate-name frame_tests "$here/probe.rs"
    LINER_FLUSH_PERIOD=60 TMPDIR="$out" "$out/frame_tests" --exact tests::frame_boundaries
fi
