#!/bin/bash
set -eu
p=$(dirname "$0")/..
out=$1
mkdir "$out"
for n in 2 3; do
  if [ "$n" = 2 ]; then
    hash=7e4af0ca4f6caed20e900d564c242b8e5d4903fdacf31d3daf527b66fe6f42fb
  else
    hash=f1bf18183cf54e8d6059647fc3063646a1801cf30896933ec2311622cc4b9a27
  fi
  echo "$hash  work/pl$n.crate" | sha256sum -c -
  dir=$out/$n
  mkdir "$dir"
  tar xf work/pl$n.crate -C "$dir"
  mv "$dir/parking_lot-0.12.$n" "$dir/workspace"
  m=$dir/workspace/Cargo.toml
  # Use the published library with no test dependencies, selecting the
  # same Linux dependency paths and release profile as hl-node.
  # Remove only non-default feature forwarding to unavailable optional packages.
  sed -i '/^\[dev-dependencies.bincode\]/,/^\[features\]/{ /^\[features\]/!d; }
          /^owning_ref = /d; /^serde = /d; /^deadlock_detection = /d' "$m"
  sed -n '/^\[profile.release\]/,/^$/p' src/hl-node/Cargo.toml >>"$m"
  echo '[patch.crates-io]' >>"$m"
  grep -E '^(lock_api|parking_lot_core|scopeguard|libc|cfg-if|smallvec) = \{ path' src/hl-node/Cargo.toml |
    sed "s|\"\.\./|\"$PWD/src/|g" >>"$m"
  cargo generate-lockfile --manifest-path "$m" --offline
  CARGO_PROFILE_RELEASE_LTO=thin cargo build --offline --locked --manifest-path "$m" --release --lib --target-dir "$dir" -j2
  bash "$p/parking-condvar-tls/build.sh" "$dir" "$out/c$n"
done
diff -r "$out/3/workspace/src" src/net-utils/vendor/parking_lot-0.12.3/src
sed 's/^version = "0.12.2"$/version = "0.12.3"/' "$out/2/workspace/Cargo.lock" | cmp - "$out/3/workspace/Cargo.lock"
