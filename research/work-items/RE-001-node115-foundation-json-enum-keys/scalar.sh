#!/usr/bin/env bash
set -eu
# Retain the same error and result cleanup types in the MIT oracle harness.
base=research/work-items/RE-001-foundation-oracle-scalar
stage="$1-src"
mkdir "$stage"
mkdir "$stage/src"
cp "$base/build.sh" "$stage/"
cp "$base/src/main.rs" "$stage/src/"
sed '/pub fn exercise(data: .*{/a\    black_box(std::ptr::drop_in_place::<serde_json::Error> as *const ());\n    black_box(std::ptr::drop_in_place::<Result<ReferenceOracleScalar, serde_json::Error>> as *const ());\n    black_box(std::ptr::drop_in_place::<Vec<Result<ReferenceOracleScalar,serde_json::Error>>> as *const ());' \
    "$base/src/lib.rs" >"$stage/src/lib.rs"
bash "$stage/build.sh" "$1" "$2" "$3"
