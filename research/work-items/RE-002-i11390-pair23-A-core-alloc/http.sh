#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
d=${1:?fresh directory}
q=research/work-items/RE-002-hyper-remote-poll
a=research/work-items/RE-002-hyper-dns-caller
mkdir -p "$d/src" "$d/hyper-fork"
cp "$p/http.rs" "$d/src/main.rs"
cat "$a/dns.rs" >> "$d/src/main.rs"
cat >> "$d/src/main.rs" <<'RS'
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
RS
archive=("${CARGO_HOME:-$HOME/.cargo}"/registry/cache/*/hyper-0.14.16.crate)
echo "b7ec3e62bdc98a2f0393a5048e4c30ef659440ea6e0e572965103e72bd836f55  ${archive[0]}" | sha256sum -c -
tar xzf "${archive[0]}" -C "$d/hyper-fork" --strip-components 1
patch -p1 -d "$d/hyper-fork" <research/work-items/RE-002-i3929-p01-hyper-fork-client/harness/hyper-fork.patch
python3 - "$d/hyper-fork/src/client/connect/http.rs" <<'PY'
from pathlib import Path
import sys,hashlib
p=Path(sys.argv[1])
manifest = p.parents[3]/"Cargo.toml"
manifest.write_text(manifest.read_text().replace('crate-type = ["lib", "staticlib", "cdylib"]','crate-type = ["lib"]'))
lines=p.read_text().splitlines()
lines[337]=''
lines[357]='        let dst_url = dst.to_string();'
lines[535:539]=[lines[537],lines[535],lines[538],lines[536]]
lines[572]=''
p.write_text('\n'.join(lines)+'\n')
assert hashlib.sha256(p.read_bytes()).hexdigest() == "f4e83626d3a216d01102fbc32ba493120455dbc6a4f5afcafb040c8ca1d4b728"
PY
sed '/^hyper-tls = /d;/^tikv-jemallocator = /d' "$q/probe.toml" > "$d/Cargo.toml"
cp "$p/http.lock" "$d/Cargo.lock"
export CARGO_BUILD_JOBS=1
queue=$(cd "$d/../queue-a" && pwd)
for pass in dns1 dns2; do
    mkdir "$d/$pass"
    touch "$d/src/main.rs"
    cargo +1.95.0 rustc --release --offline --locked --manifest-path "$d/Cargo.toml" \
        --target-dir "$d/build" --features hyper/stream --target x86_64-unknown-linux-gnu \
        --bin hl_poll_liballoc -- -Ccodegen-units=3 -Csave-temps -Clinker=true \
        --extern tikv_jemallocator="$queue/libtikv_jemallocator.rlib" -Ldependency="$queue"
    cp "$d"/build/x86_64-unknown-linux-gnu/release/deps/hl_poll_liballoc-*.hl_poll_liballoc.*.rcgu.o "$d/$pass/"
done
diff -qr "$d/dns1" "$d/dns2"
