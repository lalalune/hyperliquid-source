#!/usr/bin/env bash
# Variant builds of the mapper model; each prints verify.py --trial for one source or flag change.
# Usage: bash experiments.sh OUT   (rustc 1.95.0, offline; writes only below OUT)
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$(mkdir -p "$1" && cd "$1" && pwd)
run() {
    local name=$1 old=$2 new=$3 flags=$4 env=$5
    rm -rf "$out/src"; mkdir -p "$out/src"
    cp -r "$here/model" "$out/src/model"
    sed -i "s|\.\./\.\./\.\./\.\./\.\./src/|$here/../../../src/|; s|\.\./\.\./\.\./\.\./src/|$here/../../../src/|" "$out/src/model/node/Cargo.toml" "$out/src/model/Cargo.toml"
    python3 - "$out/src/model/node/src/startup.rs" "$old" "$new" <<PY
import sys
p, old, new = sys.argv[1:]
s = open(p).read()
for o, n in zip(old.split("|||"), new.split("|||")):
    assert o in s, o
    s = s.replace(o, n)
open(p, "w").write(s)
PY
    (cd "$out/src/model" && env $env RUSTC_BOOTSTRAP=1 RUSTFLAGS="-Zshare-generics=no $flags" CARGO_TARGET_DIR="$out/target" cargo +1.95.0 build --release --offline -q 2>/dev/null)
    printf "%s: " "$name"
    python3 -B "$here/verify.py" --model "$out/target/release/hl" --trial
}
run 'final' 'Ok(start.saturating_add(count))' 'Ok(start.saturating_add(count))' '' 'X=1'
run 'find-then-separate-let-else' 'let Some(fln) = ext::list_files(date_dir)?.into_iter().rev().find(|f| !f.ends_with(ext::LZ4_EXT)) else {' 'let fln = ext::list_files(date_dir)?.into_iter().rev().find(|f| !f.ends_with(ext::LZ4_EXT)); let Some(fln) = fln else {' '' 'X=1'
run 'literal-lz4-suffix' 'f.ends_with(ext::LZ4_EXT)' 'f.ends_with(".lz4")' '' 'X=1'
run 'name-match-some' 'let name = std::path::Path::new(&fln).file_name().and_then(|n| n.to_str()).unwrap_or(&fln);' 'let name = match std::path::Path::new(&fln).file_name() { Some(n) => n.to_str().unwrap_or(&fln), None => &fln };' '' 'X=1'
run 'name-from-utf8-err-first' 'let name = std::path::Path::new(&fln).file_name().and_then(|n| n.to_str()).unwrap_or(&fln);' 'let name = match std::path::Path::new(&fln).file_name() { Some(n) => match std::str::from_utf8(n.as_encoded_bytes()) { Err(_) => fln.as_str(), Ok(s) => s }, None => &fln };' '' 'X=1'
run 'name-is-err' 'let name = std::path::Path::new(&fln).file_name().and_then(|n| n.to_str()).unwrap_or(&fln);' 'let name = match std::path::Path::new(&fln).file_name() { Some(n) => { let r = std::str::from_utf8(n.as_encoded_bytes()); if r.is_err() { fln.as_str() } else { r.unwrap() } }, None => &fln };' '' 'X=1'
run 'add-checked-unwrap-or' 'Ok(start.saturating_add(count))' 'Ok(start.checked_add(count).unwrap_or(u64::MAX))' '' 'X=1'
run 'add-overflowing' 'Ok(start.saturating_add(count))' 'let (v, o) = start.overflowing_add(count); Ok(if o { u64::MAX } else { v })' '' 'X=1'
run 'add-u128-min' 'Ok(start.saturating_add(count))' 'Ok((start as u128 + count as u128).min(u64::MAX as u128) as u64)' '' 'X=1'
run 'add-map-result' 'let count = ext::line_count(&fln)?;|||Ok(start.saturating_add(count))' 'let count = ext::line_count(&fln);|||count.map(|c| start.saturating_add(c))' '' 'X=1'
run 'cgu-1' 'Ok(start.saturating_add(count))' 'Ok(start.saturating_add(count))' '' 'CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1'
run 'cgu-2' 'Ok(start.saturating_add(count))' 'Ok(start.saturating_add(count))' '' 'CARGO_PROFILE_RELEASE_CODEGEN_UNITS=2'
run 'cgu-16' 'Ok(start.saturating_add(count))' 'Ok(start.saturating_add(count))' '' 'CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16'
