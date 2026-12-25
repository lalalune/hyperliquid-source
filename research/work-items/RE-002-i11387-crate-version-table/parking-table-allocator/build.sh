#!/bin/bash
set -eu
root=$PWD/$1
mkdir "$root"
cargo build --locked --offline --release --manifest-path src/node115-risk-spot-keyed-refresh/Cargo.toml -p tikv-jemallocator --lib -j2 --target-dir "$2"
jem=$PWD/$2/release/deps
sha256sum -c <<'SUM'
1e401f977ab385c9e4e3ab30627d6f26d00e2c73eef317493c4ec6d468726cf8  work/p11387/parking_lot_core-0.9.10.crate
2621685985a2ebf1c516881c026032ac7deafcda1a2c9b7850dc81e3dfcb64c1  work/p11387/parking_lot_core-0.9.12.crate
SUM
for n in 10 12; do
  d=$root/$n
  mkdir "$d"
  tar xf work/p11387/parking_lot_core-0.9.$n.crate -C "$d"
  mv "$d"/parking_lot_core-* "$d/core"
  sed -i '/^\[target.*redox/,$d' "$d/core/Cargo.toml"
  printf '\n[target."cfg(unix)".dependencies.libc]\nversion = "0.2.95"\n' >>"$d/core/Cargo.toml"
  cp -r src/net-utils/vendor/parking_lot-0.12.3 "$d/workspace"
  m=$d/workspace/Cargo.toml
  sed -i '/^\[dev-dependencies.bincode\]/,/^\[features\]/{ /^\[features\]/!d; }
          /^owning_ref = /d; /^serde = /d; /^deadlock_detection = /d' "$m"
  sed -n '/^\[profile.release\]/,/^$/p' src/hl-node/Cargo.toml >>"$m"
  echo '[patch.crates-io]' >>"$m"
  echo 'parking_lot_core = { path = "../core" }' >>"$m"
  grep -E '^(lock_api|scopeguard|libc|cfg-if|smallvec) = \{ path' src/hl-node/Cargo.toml | sed "s|\"\.\./|\"$PWD/src/|g" >>"$m"
  cargo generate-lockfile --offline --manifest-path "$m"
  CARGO_PROFILE_RELEASE_LTO=thin cargo build --locked --offline --release --lib --manifest-path "$m" --target-dir "$d" -j2
  deps=$d/release/deps
  for kind in jem system; do
    mkdir "$d/$kind"
    flags=()
    if [ "$kind" = jem ]; then
      flags=(--cfg jem -L dependency="$jem" --extern tikv_jemallocator="$(echo "$jem"/libtikv_jemallocator-*.rlib)")
    fi
    (cd "$d/$kind"
    rustc --crate-type=cdylib --edition=2021 -O -Coverflow-checks=yes -Clto=thin -Csave-temps -Ccodegen-units=16 -L dependency="$deps" --extern parking_lot="$(echo "$deps"/libparking_lot-*.rlib)" "${flags[@]}" --crate-name probe - <<'RS'
#[cfg(jem)]
#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[export_name="probe_entry"]
pub fn entry() {
    let mutex = std::hint::black_box(parking_lot::Mutex::new(1));
    parking_lot::Condvar::new().wait(&mut mutex.lock());
}
RS
    )
  done
done
