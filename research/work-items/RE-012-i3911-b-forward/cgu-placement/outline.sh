#!/usr/bin/env bash
# From the repository root: link the probe at one codegen unit with tokio's list Tx::push and Rx::pop marked
# inline(never) in a scratch copy of the vendored tokio, then compare the closure body with 0x5a35480.
# Diagnostic only: the attribute is not a claim about the node's source. Nothing is executed.
set -euo pipefail
p=research/work-items/RE-012-i3911-b-forward/cgu-placement
R=$PWD
out=$(mktemp -d "$R/work/forward-outline.XXXXXX" 2>/dev/null || { mkdir -p "$R/work"; mktemp -d "$R/work/forward-outline.XXXXXX"; })
cp -r "$p" "$out/probe"
cp -r src/net-utils/vendor/tokio-1.53.1 "$out/tokio"
python3 - "$out" "$R" <<'EOF'
import sys
W, R = sys.argv[1], sys.argv[2]
c = open(W + '/probe/Cargo.toml').read()
c = c.replace('tokio = { path = "../../../../src/net-utils/vendor/tokio-1.53.1" }', 'tokio = { path = "' + W + '/tokio" }')
open(W + '/probe/Cargo.toml', 'w').write(c.replace('../../../../', R + '/'))
m = open(W + '/probe/main.rs').read()
open(W + '/probe/main.rs', 'w').write(m.replace('../../RE-012-i3911-b-blocking-recv', R + '/research/work-items/RE-012-i3911-b-blocking-recv'))
f = W + '/tokio/src/sync/mpsc/list.rs'
t = open(f).read()
a = chr(35) + '[inline(never)]' + chr(10) + '    '
for sig in ('pub(crate) fn push(&self, value: T) {', 'pub(crate) fn pop(&mut self, tx: &Tx<T>)'):
    assert t.count(sig) == 1
    t = t.replace(sig, a + sig)
open(f, 'w').write(t)
EOF
export CARGO_HOME="$out/home" CARGO_TARGET_DIR="$out/build" RUSTFLAGS="--remap-path-prefix=$R=."
(cd "$out/probe" && cargo +1.95.0 rustc --offline --release -- -Ccodegen-units=1 -Clink-arg=-Wl,--emit-relocs 2>&1 | grep -E '^error' || true)
bin="$out/build/release/heap-poll"
python3 -B "$p/inspect_probe.py" "$bin"
read -r start size < <(nm -S -C "$bin" | awk '/call_once\{\{vtable.shim\}\}/ {print $1, $2}' | sort -k2 | tail -1)
echo "closure shim at 0x$start size $((16#$size))"
python3 -B "$p/cmp_native.py" "$bin" "$start" "$((16#$size))"
rm -rf "$out"
