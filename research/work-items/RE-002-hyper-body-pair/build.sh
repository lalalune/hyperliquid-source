#!/usr/bin/env bash
set -eu
export CARGO_BUILD_JOBS=5 RUSTFLAGS="-C save-temps"
s=research/work-items/RE-002-hyper-body-pair
q=research/work-items/RE-002-hyper-remote-poll
sha256sum -c "$s/inputs.sha256"
d=work/i27paired
mkdir "$d" "$d/src"
cp "$s/"*.rs "$d/src/"
sed 's/hl_poll_liballoc/hl_twobody/g' "$q/probe.toml" >"$d/Cargo.toml"
sed 's/hl_poll_liballoc/hl_twobody/g' "$q/probe.lock" >"$d/Cargo.lock"
src=("${CARGO_HOME:-$HOME/.cargo}"/registry/src/*/hyper-0.14.16)
test "${#src[@]}" = 1
cp -R "$src" "$d/hyper-fork"
patch -p1 -d "$d/hyper-fork" <research/work-items/RE-002-i3929-p01-hyper-fork-client/harness/hyper-fork.patch
file=$d/hyper-fork/src/client/connect/http.rs
sed -i '536d;537d;538a\    dst_url: String,
539a\    override_addr: Option<SocketAddr>,
/debug!("connecting to {}", addr);/s/.*//
338s/.*//
358c\        let dst_url = dst.to_string();' "$file"
for pass in a b; do
    target=work/h$pass
    for n in 4 9; do
        dst="$d/$pass-$n"
        mkdir "$dst"
        touch "$d"/src/*.rs
        cargo +1.95.0 build --offline --locked --release --manifest-path "$d/Cargo.toml" \
            --target-dir "$target" --features hyper/stream \
            --config "profile.release.package.hl_twobody.codegen-units=$n"
        key=$(find "$target/release/deps" -name 'hl_twobody-*' -samefile "$target/release/hl_twobody")
        test -n "$key"
        cp "$key".hl_twobody*.rcgu.o "$key".h2-*.h2.*.rcgu.o "$dst/"
        cp "$key" "$dst/probe"
    done
done
