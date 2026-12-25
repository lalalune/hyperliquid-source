#!/usr/bin/env bash
# Run from the repository root. The only native executable run here reads synthetic fixtures.
set -euo pipefail
p=$(dirname "$0")
out=${1:?new directory under work/}
mkdir "$out"
triple=x86_64-unknown-linux-gnu
base=$out/target
d=$base/$triple/release/deps
rustc +1.95.0 -vV
deps() {
    local m=$1
    shift
    sha256sum "$m"/Cargo.{toml,lock}
    CARGO_NET_OFFLINE=true cargo +1.95.0 build --offline --locked --jobs 1 --release \
        --manifest-path "$m/Cargo.toml" --target "$triple" --target-dir "$base" "$@" \
        >>"$out/cargo.log" 2>&1
}
deps research/work-items/RE-012-info-error-cleanup-115 \
    -p anyhow -p bytes -p serde -p serde_json -p rmp -p rmp-serde -p tikv-jemallocator
deps research/work-items/RE-008-i3928-exchange-user-known-115/harness -p indexmap -p primitive-types
flags=(--edition=2021 --target "$triple" -Copt-level=3 -Coverflow-checks=yes
       -Ldependency="$base/release/deps" -Ldependency="$d")
for name in serde anyhow bytes rmp rmp_serde tikv_jemallocator serde_json indexmap primitive_types; do
    lib=("$d"/lib"$name"-*.rlib)
    test "${#lib[@]}" = 1 && test -f "${lib[0]}" || exit 1
    flags+=(--extern "$name=${lib[0]}")
done
for n in 16 4; do
    path=$out/cgu$n
    mkdir "$path"
    rustc +1.95.0 "${flags[@]}" --out-dir "$path" --crate-name shares -Clto=thin \
        -Ccodegen-units="$n" -Csave-temps -Cllvm-args=-threads=1 "$p/shares.rs"
    # The shared ELF reader discovers probe.*.rcgu.o. Keep each compiler object unchanged.
    (cd "$path" && for f in shares.*.rcgu.o; do ln -s "$f" "probe.${f#shares.}"; done)
done
rustc +1.95.0 "${flags[@]}" -Copt-level=1 --cfg differential --crate-name fixtures \
    "$p/shares.rs" -o "$out/fixtures"
python3 -B "$p/differential.py" "$out/fixtures"
python3 -B "$p/validate.py" --build "$out"
