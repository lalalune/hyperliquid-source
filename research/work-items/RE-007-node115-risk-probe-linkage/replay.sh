#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
mkdir -p work
out=$(mktemp -d work/risk-link.XXXXXXXX)
export CARGO_HOME="$PWD/$out/home" CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}"
mkdir -p "$CARGO_HOME"
sha256sum -c <<<'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  artifacts/node/115/hl-node'
rustc +1.95.0 -Vv
for part in initial-shortfall margin-table-serde; do
    crate="src/node115-risk-$part"
    packet="research/work-items/RE-007-i3916-risk-$part"
    if [[ $part == margin-table-serde ]]; then packet+=-wave2; fi
    printf 'Checking %s\n' "$crate"
    flags=(--locked --offline --manifest-path "$crate/Cargo.toml" --target-dir "$out/$part")
    cargo +1.95.0 test --quiet --workspace "${flags[@]}" 2>"$out/$part.test-stderr" || {
        tail -60 "$out/$part.test-stderr" >&2
        exit 1
    }
    cargo +1.95.0 build --quiet --release "${flags[@]}" 2>"$out/$part.build-stderr" || {
        tail -60 "$out/$part.build-stderr" >&2
        exit 1
    }
    bin="risk_${part//-/_}"
    test -x "$out/$part/release/$bin"
    printf 'Linked %s\n' "$bin"
    python3 -B "$packet/verify.py" --rebuild --self-test
done
