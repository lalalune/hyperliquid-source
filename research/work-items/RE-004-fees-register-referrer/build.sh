#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Temporary extension of the matched set_referrer crate, same depth for Cargo paths.
set -eu
here=$(dirname "$0")
base=research/work-items/RE-004-node115-set-referrer
dir=work/referrer-build
mkdir -p "$dir"
for build in a b; do
    d="$dir/$build"
    mkdir -p "$d"
    cp -r "$base"/{Cargo.toml,Cargo.lock,src} "$d"
    cp src/node115-fees/src/referral_total.rs "$here/register.rs" "$d/src/"
    sed -i '/pub mod l1_map;/a pub mod register;\npub mod referral_total;
        s/before: \[u64; 24\],/pub volume: referral_total::VolumeUser,/
        /    Quota =/i\    Length = 0xa4, Taken = 0xa7, Registered = 0xa8, Volume = 0xa9,
    ' "$d/src/lib.rs"
    sed -i '/^impl VolumeUser {/i impl Default for VolumeUser { fn default() -> Self { Self::new(TokenVolumes::Deque(VecDeque::new())) } }
        /pub fn total_volume/i\    #[inline(always)]
    ' "$d/src/referral_total.rs"
    sed -i 's/for f in \[/for f in [set_referrer::register::register_referrer as *const (), /' "$d/src/bin/roots.rs"
    sed -i 's/pub fn entry(/pub(crate) fn entry(/' "$d/src/l1_map.rs"
    cat "$here/checks.rs" >>"$d/src/tests.rs"
    RUSTFLAGS=-Csave-temps cargo +1.95.0 build --offline --locked --manifest-path "$d/Cargo.toml" \
        --release --bin roots -j4 --target-dir "$dir/out-$build"
done
