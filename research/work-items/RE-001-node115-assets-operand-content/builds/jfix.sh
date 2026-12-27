#!/bin/bash
# jfix.sh PACKET[/DIR] UNITS|- [cargo args]: the harness of a packet with the published crates that #115 uses (serde_json 1.0.152, memchr 2.8.2) and with
# the record names of #115 (Ownership, UserState)
p=$1; u=$2; shift 2; h=$T/jf/${p//\//-}
if [ ! -d $h ]; then mkdir -p $T/jf; cp -R $W/$p $h; find $h -name target -prune -exec rm -rf {} +
  find $h -name Cargo.toml | xargs sed -i -E "s@\"(\.\./)+src/@\"$PWD/src/@; s@\"(\.\./)+(research/work-items/)?RE-@\"$PWD/$W/RE-@; s@src/node-runtime/vendor/serde_json-1\.0\.154@src/global-constants/vendor/serde_json-1.0.152@; s@src/[a-z0-9-]*/vendor/memchr-2\.8\.[34]@src/global-constants/vendor/memchr-2.8.2@; s/(serde_json.*\"=?)1\.0\.154/\11.0.152/; s/(memchr.*\"=?)2\.8\.[34]/\12.8.2/"
  find $h -name '*.rs' | xargs sed -i -E 's/^( *)pub struct Vault(Ownership|UserState) \{/\1#[serde(rename = "\2")]\n\1pub struct Vault\2 {/'
  rm -f $h/Cargo.lock; cargo generate-lockfile --offline --manifest-path $h/Cargo.toml; grep -A1 -E 'name = "(serde_json|memchr)"' $h/Cargo.lock
fi
[ "$u" = - ] || export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=$u
CARGO_INCREMENTAL=0 RUSTFLAGS="${RF--C symbol-mangling-version=v0}" CARGO_TARGET_DIR=$PWD/$O/t cargo build --release --offline --target x86_64-unknown-linux-gnu --manifest-path $h/Cargo.toml "$@"
