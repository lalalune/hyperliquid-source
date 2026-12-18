#!/usr/bin/env bash
set -eu
export CARGO_BUILD_JOBS=5 RUSTFLAGS="-C save-temps"
p=research/work-items/RE-002-hyper-remote-poll
patchfile=research/work-items/RE-002-i3929-p01-hyper-fork-client/harness/hyper-fork.patch
src=("${CARGO_HOME:-$HOME/.cargo}"/registry/src/*/hyper-0.14.16)
test "${#src[@]}" = 1
sha256sum -c "$p/inputs.sha256"
for mode in remote event binary late; do
    d=work/i27pin-$mode
    mkdir "$d" "$d/src"
    cp "$p/probe.toml" "$d/Cargo.toml"
    cp "$p/probe.lock" "$d/Cargo.lock"
    cp "$p/"*.rs "$d/src/"
    cp -R "$src" "$d/hyper-fork"
    patch -p1 -d "$d/hyper-fork" <"$patchfile"
    file=$d/hyper-fork/src/client/connect/http.rs
    sed -i '536d;537d;538a\    dst_url: String,
539a\    override_addr: Option<SocketAddr>,' "$file"
    if test "$mode" != event; then
        sed -i '/debug!("connecting to {}", addr);/s/.*//' "$file"
    fi
    if test "$mode" = late; then
        sed -i '338s/.*//;358c\        let dst_url = dst.to_string();' "$file"
    fi
    units=3
    if test "$mode" = remote; then units="3 2"; fi
    if test "$mode" = binary; then
        tail -2 "$d/src/lib.rs" >>"$d/src/main.rs"
        sed -i '/^#\[global_allocator\]/,+1d' "$d/src/lib.rs"
    fi
    sha256sum "$file"
    for pass in a b; do
        for n in $units; do
            dst="$d/$pass-$n"
            mkdir "$dst"
            touch "$d/src/"*.rs
            target=work/h$pass
            cargo +1.95.0 rustc --bin hl_poll_liballoc --release --offline --locked --features hyper/stream \
                --manifest-path "$d/Cargo.toml" --target-dir "$target" \
                --config "profile.release.package.hl_poll_liballoc.codegen-units=$n"
            key=$(find "$target/release/deps" -name 'hl_poll_liballoc-*' -samefile "$target/release/hl_poll_liballoc")
            test -n "$key"
            cp "$key".{hl_poll_liballoc,hyper.hyper}.*.rcgu.o "$dst/"
        done
    done
done
