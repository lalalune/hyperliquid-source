#!/usr/bin/env bash
# build.sh WORKDIR : rebuild the probes. Objects only are kept and nothing is run.
set -euo pipefail
export CARGO_BUILD_JOBS=5 CARGO_INCREMENTAL=0 RUSTFLAGS="-C save-temps"
p=$(cd "$(dirname "$0")" && pwd)
patchfile=research/work-items/RE-002-i3929-p01-hyper-fork-client/harness/hyper-fork.patch
src=("${CARGO_HOME:-$HOME/.cargo}"/registry/src/*/hyper-0.14.16)
test "${#src[@]}" = 1
sha256sum -c --quiet "$p/inputs.sha256"
w=$1
mkdir -p "$w"
fork() { # the patched hyper of one probe
    local d=$1
    cp -R "$src" "$d/hyper-fork"
    patch -s -p1 -d "$d/hyper-fork" < "$patchfile"
    # Field order, late URL formatting and the absent event: RE-002-hyper-dns-caller.
    # {:?}: 0x15aec69 loads the Debug formatter of SocketAddr, not Display.
    sed -i '536d;537d;538a\    dst_url: String,
539a\    override_addr: Option<SocketAddr>,
/debug!("connecting to {}", addr);/s/.*//
s/hyper-fork only trying {} on/hyper-fork only trying {:?} on/
338s/.*//
358c\        let dst_url = dst.to_string();' "$d/hyper-fork/src/client/connect/http.rs"
}
for spec in cli:1,3,16 two:5,12 plain:6; do
    v=${spec%%:*}
    d=$w/$v
    mkdir "$d" "$d/src"
    cp "$p/harness/probe.toml" "$d/Cargo.toml"
    cp "$p/harness/probe.lock" "$d/Cargo.lock"
    cp "$p/harness/lib.rs" "$d/src/lib.rs"
    cp "$p/harness/$v.rs" "$d/src/main.rs"
    fork "$d"
    for n in $(tr , ' ' <<< "${spec#*:}"); do
        touch "$d/src/"*.rs
        cargo +1.95.0 rustc --bin hl_poll_liballoc --release --offline --locked --features hyper/stream \
            --manifest-path "$d/Cargo.toml" --target-dir "$w/target" \
            --config "profile.release.package.hl_poll_liballoc.codegen-units=$n" 2> "$d/$n.log" || { tail -20 "$d/$n.log"; exit 1; }
        key=$(find "$w/target/release/deps" -name 'hl_poll_liballoc-*' -samefile "$w/target/release/hl_poll_liballoc")
        test -n "$key"
        mkdir "$d/o$n"
        cp "$key".*.rcgu.o "$d/o$n/"
        rm -f "$key".*.rcgu.*
    done
done
# Second set: chosen driver functions and unit counts of configs.tsv.
while IFS=$'\t' read -r id v n roots; do
    [ "$id" != build ] || continue
    d=$w/src-$id
    mkdir "$d" "$d/src" "$w/$id"
    cp "$p/harness/$v/probe.toml" "$d/Cargo.toml"
    cp "$p/harness/$v/probe.lock" "$d/Cargo.lock"
    cp "$p/harness/lib.rs" "$d/src/lib.rs"
    python3 -B "$p/roots.py" "$v" "$roots" > "$d/src/main.rs"
    [ "$v" != cli ] || fork "$d"
    name=$(sed -n 's/^name = "\(.*\)"/\1/p' "$d/Cargo.toml" | head -1)
    cargo +1.95.0 rustc --bin "$name" --release --offline --locked --manifest-path "$d/Cargo.toml" \
        --target-dir "$w/target-$v" --config "profile.release.package.$name.codegen-units=$n" 2> "$d/log" ||
        { tail -20 "$d/log"; exit 1; }
    key=$(find "$w/target-$v/release/deps" -name "$name-*" -samefile "$w/target-$v/release/$name")
    test -n "$key"
    cp "$key".*.rcgu.o "$w/$id/"
    rm -f "$key".*.rcgu.*
done < "$p/configs.tsv"
