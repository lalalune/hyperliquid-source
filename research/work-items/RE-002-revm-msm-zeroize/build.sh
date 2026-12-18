#!/usr/bin/env bash
# Run at repository root with the zf1 lock and control dependencies cached.
set -eu
p=$(dirname "$0")
h=research/work-items/RE-002-node115-zforks-thinlto-byte-matches/zf1
base=work/i16probe
mkdir "$base"
mkdir "$base/src"
cp "$h/Cargo.lock" "$base/"
cp "$p/probe.rs" "$base/src/main.rs"
sed -n '1,6p;/^tikv-jemallocator/p;/^revm-precompile/p;/^\[profile.release\]/,$p' "$h/Cargo.toml" > "$base/Cargo.toml"
cargo +1.95.0 metadata --offline --format-version 1 --manifest-path "$base/Cargo.toml" \
    --filter-platform x86_64-unknown-linux-gnu >/dev/null
for mode in zero z1.8.1 v0 v1; do
    d=work/i16$mode
    test ! -e "$d"
    cp -r "$base" "$d"
    package=zeroize
    version=1.8.2
    case "$mode" in
        zero) base="$d" ;;
        z1.8.1) version=1.8.1 ;;
        v*) package=revm-precompile
            version=36.0.${mode#v}
            sed -i "s/=36.0.3/=$version/" "$d/Cargo.toml" ;;
    esac
    cargo +1.95.0 update --offline --manifest-path "$d/Cargo.toml" -p "$package" --precise "$version"
done
sha256sum -c "$p/locks.sha256"
export RUSTFLAGS="-C save-temps" CARGO_BUILD_JOBS=5
for copy in a b; do
    for mode in probe zero v0 v1 z1.8.1; do
        build=(cargo +1.95.0 build --release --locked --offline --target-dir "work/i16$copy"
               --manifest-path "work/i16$mode/Cargo.toml")
        "${build[@]}" --config 'profile.release.package.revm-precompile.codegen-units=15'
        if [ "$mode" = zero ]; then "${build[@]}"; fi
    done
done
