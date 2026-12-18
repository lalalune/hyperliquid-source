#!/usr/bin/env bash
set -eu
export CARGO_BUILD_JOBS=5 RUSTFLAGS="-C save-temps"
p=research/work-items/RE-002-hyper-override-socket
base=research/work-items/RE-002-tls-override-call
patchfile=research/work-items/RE-002-i3929-p01-hyper-fork-client/harness/hyper-fork.patch
src=("${CARGO_HOME:-$HOME/.cargo}"/registry/src/*/hyper-0.14.16)
test "${#src[@]}" = 1
sha256sum -c "$p/inputs.sha256"
for mode in addresses adjacent ordered override stock shared quiet; do
    d=work/i27socket-$mode
    mkdir "$d" "$d/src"
    cp "$base/probe.toml" "$d/Cargo.toml"
    cp "$base/probe.lock" "$d/Cargo.lock"
    cp "$base/probe.rs" "$d/src/main.rs"
    cp -R "$src" "$d/hyper-fork"
    if test "$mode" != stock; then
        patch -p1 -d "$d/hyper-fork" <"$patchfile"
    fi
    file=$d/hyper-fork/src/client/connect/http.rs
    if test "$mode" = shared; then
        sed -i 's/dst_url: String/dst_url: Arc<str>/g;s/let dst_url = dst.to_string();/let dst_url: Arc<str> = dst.to_string().into();/' "$file"
    fi
    if test "$mode" = ordered; then
        sed -i '537d;539a\    override_addr: Option<SocketAddr>,' "$file"
    fi
    if test "$mode" = addresses; then
        sed -i '536d;537d;538a\    dst_url: String,
539a\    override_addr: Option<SocketAddr>,' "$file"
    fi
    if test "$mode" = adjacent; then
        sed -i '536d;537d;539a\    dst_url: String,\n    override_addr: Option<SocketAddr>,' "$file"
    fi
    features=hyper/stream
    if test "$mode" = quiet; then features+=,tracing/release_max_level_error; fi
    sha256sum "$file"
    for pass in a b; do
        dst="$d/$pass"
        mkdir "$dst"
        touch "$d/src/main.rs"
        target=work/h$pass
        cargo +1.95.0 build --release --offline --locked --features "$features" \
            --manifest-path "$d/Cargo.toml" --target-dir "$target" \
            --config "profile.release.package.hl_poll_forkroot.codegen-units=4"
        key=$(find "$target/release/deps" -name 'hl_poll_forkroot-*' -samefile "$target/release/hl_poll_forkroot")
        test -n "$key"
        cp "$key".{hyper.hyper,socket2-,hl_poll_forkroot.}*.rcgu.o "$dst/"
    done
done
