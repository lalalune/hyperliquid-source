#!/usr/bin/env bash
set -eu
export CARGO_BUILD_JOBS=5 RUSTFLAGS="-C save-temps"
p=research/work-items/RE-002-hyper-dns-caller
q=research/work-items/RE-002-hyper-remote-poll
src=("${CARGO_HOME:-$HOME/.cargo}"/registry/src/*/hyper-0.14.16)
test "${#src[@]}" = 1
sha256sum -c "$p/inputs.sha256"
sha256sum -c "$q/inputs.sha256"
for mode in dns set; do
d=work/i27${mode}root
mkdir "$d" "$d/src"
cp "$q/probe.toml" "$d/Cargo.toml"
cp "$q/probe.lock" "$d/Cargo.lock"
cp "$q/"*.rs "$d/src/"
cp -R "$src" "$d/hyper-fork"
patch -p1 -d "$d/hyper-fork" <research/work-items/RE-002-i3929-p01-hyper-fork-client/harness/hyper-fork.patch
file=$d/hyper-fork/src/client/connect/http.rs
sed -i '536d;537d;538a\    dst_url: String,
539a\    override_addr: Option<SocketAddr>,
/debug!("connecting to {}", addr);/s/.*//
338s/.*//
358c\        let dst_url = dst.to_string();' "$file"
sed -i '/fn main() {/a\    std::hint::black_box(make as fn(_) -> _);' "$d/src/main.rs"
cat "$p/$mode.rs" >>"$d/src/main.rs"
for pass in a b; do
    for n in 3 4; do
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
