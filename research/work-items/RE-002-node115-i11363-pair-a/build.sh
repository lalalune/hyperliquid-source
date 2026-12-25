#!/usr/bin/env bash
# MIT. From the repository root, use only pinned local source archives.
set -euo pipefail
export LC_ALL=C RUSTUP_TOOLCHAIN=1.95.0 CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1
p=research/work-items/RE-002-node115-i11363-pair-a
w=work/i11363-pair-a
cache=${CARGO_HOME:-$HOME/.cargo}/registry/cache/index.crates.io-1949cf8c6b5b557f
jem=research/work-items/RE-002-i3929-sysroot-btree-fromiter-census/harness/jem_abi.rs
mkdir -p "$w"
export TMPDIR="$PWD/$w"
rustc -Vv
sha256sum -c <<<"bb2477df70b87ab336ac26e8416d008cb3d0016eaf70ae9acbff40dc80a72789  $jem"
(cd "$cache" && sha256sum -c - <<'SUMS'
a21f936df1771bf62b77f047b726c4625ff2e8aa607c01ec06e5a05bd8463401  chrono-0.4.38.crate
071dfc062690e90b734c0b2273ce72ad0ffa95f0c74596bc250dcfd960262841  num-traits-0.2.19.crate
e31bc9ad994ba00e440a8aa5c9ef0ec67d5cb5e5cb0cc7f8b744a35b389cc470  iana-time-zone-0.1.65.crate
SUMS
)
cpu=$(awk '/^Cpus_allowed_list:/ {split($2,c,/[-,]/); print c[1]}' /proc/self/status)
cc=(taskset -c "$cpu" rustc --edition=2021 --target=x86_64-unknown-linux-gnu -Copt-level=3 -Coverflow-checks=yes)
base=(--crate-type=rlib --cap-lints=allow -Ccodegen-units=1)
for run in first second; do
    dir=$(mktemp -d "$w/$run.XXXXXX")
    cp "$jem" "$p/probe.rs" "$dir/"
    (
        cd "$dir"
        for dep in chrono-0.4.38 num-traits-0.2.19 iana-time-zone-0.1.65; do
            tar xzf "$cache/$dep.crate"
        done
        "${cc[@]}" "${base[@]}" jem_abi.rs
        "${cc[@]}" "${base[@]}" --crate-name num_traits --cfg 'feature="std"' --cfg has_total_cmp num-traits-0.2.19/src/lib.rs
        "${cc[@]}" "${base[@]}" --crate-name iana_time_zone iana-time-zone-0.1.65/src/lib.rs
        "${cc[@]}" --crate-type=rlib --cap-lints=allow -Ccodegen-units=16 --crate-name chrono \
            --cfg 'feature="std"' --cfg 'feature="alloc"' --cfg 'feature="clock"' --cfg 'feature="now"' \
            --extern num_traits=libnum_traits.rlib --extern iana_time_zone=libiana_time_zone.rlib chrono-0.4.38/src/lib.rs
        "${cc[@]}" -Ccodegen-units=1 -Clto=thin -Csave-temps -L. \
            --extern jem_abi=libjem_abi.rlib --extern chrono=libchrono.rlib probe.rs
        echo "$run"
        sha256sum probe.chrono.*-cgu.{08,10,12,15}.rcgu.o.rcgu.o
    )
    printf '%s\n' "$dir" > "$w/$run.path"
done
