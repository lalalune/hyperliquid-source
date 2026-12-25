#!/usr/bin/env bash
# Build only the required published libraries, offline, from pinned manifests.
set -eu
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1
export CARGO_TARGET_DIR=$(realpath -m "$1")
export RUSTFLAGS="--remap-path-prefix=$PWD=/src"
case "$2" in
   serde)
      manifest=research/work-items/RE-002-node115-deps-wave-alloy-serde
      selected=(-p serde -p rmp-serde -p ruint -p serde_json)
      ;;
   tokio)
      manifest=research/work-items/RE-002-node115-deps-wave-tasks
      selected=(-p tokio --config profile.release.package.tokio.codegen-units=2)
      export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1
      ;;
   *) exit 2 ;;
esac
sha256sum "$manifest"/Cargo.{toml,lock}
cargo +1.95.0 build --manifest-path "$manifest/Cargo.toml" --release --offline --locked --lib "${selected[@]}"
(cd "$CARGO_TARGET_DIR/release/deps";sha256sum *.rlib)
