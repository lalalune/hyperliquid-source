#!/bin/sh
# RE-010-node115-dex-disable-precedence/authorization-emulation: re-derive
# oracle.tsv by running the #115 deploy dispatcher in tools/x86_115.py, then
# replay it against the registry as landed and against the registry before
# 94a1b61b7 (RegisterAsset checked permission ahead of the disabled byte).
# Run from the repository root after staging the packet. Only the offline
# interpreter and independently built Rust run; the captured node never does.
set -eu
packet=research/work-items/RE-010-node115-dex-disable-precedence/authorization-emulation
sha256sum artifacts/node/115/hl-node
python3 --version
python3 "$packet/verify.py" --target artifacts/node/115/hl-node
if python3 "$packet/verify.py" --target "$packet/replay.sh" > /dev/null 2>&1; then
    echo 'digest control not detected'; exit 1
fi
echo 'digest control: verify.py refuses another input'
mkdir -p work
tmp=$(mktemp -d work/authorization-emulation.XXXXXX)
mkdir "$tmp/landed"
# 2026-12-17: the oracle files are taken from the tests' include_str! paths.
# The fixed list missed RE-010-node115-set-oi-caps-apply/oracle.tsv once
# c80739dec added oi_caps_apply_emulated.rs, and the whole-suite run failed.
oracles=$(grep -ho '"\.\./\.\./\.\./research/work-items/[^"]*"' src/dex-registry/tests/*.rs \
    | sed 's|^"\.\./\.\./\.\./||; s|"$||' | sort -u)
# shellcheck disable=SC2086
git ls-files -z src/dex-registry src/node115-date-time-display \
    src/node115-hip3-disabled-record src/node115-hip3-disabled-state-codec $oracles \
    | xargs -0 tar cf - | tar xf - -C "$tmp/landed"
cp -r "$tmp/landed" "$tmp/pre-94a1b61b7"
git show 94a1b61b7 -- src/dex-registry/src/registry.rs | (cd "$tmp/pre-94a1b61b7" && patch -s -p1 -R)
export CARGO_TERM_COLOR=never CARGO_BUILD_JOBS=4 RUST_TEST_THREADS=1
cargo --version
for dir in landed pre-94a1b61b7; do
    echo "== $dir"
    if (cd "$tmp/$dir" && CARGO_TARGET_DIR=../target-$dir cargo test --offline --locked -q \
            --manifest-path src/dex-registry/Cargo.toml --test authorization_emulated > ../$dir.log 2>&1); then
        grep -E '^test result' "$tmp/$dir.log"
        echo "$dir: authorization_emulated passed"
    else
        grep -E '^(error|test result)|^ *(left|right):|assertion' "$tmp/$dir.log" | head -6
        echo "$dir: authorization_emulated FAILED"
    fi
done
echo '== landed: whole dex-registry suite'
if (cd "$tmp/landed" && CARGO_TARGET_DIR=../target-landed cargo test --offline --locked -q \
        --manifest-path src/dex-registry/Cargo.toml > ../suite.log 2>&1); then
    awk '/^test result/ {p += $4; f += $6} END {print "dex-registry: " p " passed, " f " failed"}' "$tmp/suite.log"
else
    grep -E '^(error|test result)|FAILED|panicked' "$tmp/suite.log" | head -8
    echo 'dex-registry: cargo test FAILED'
fi
rm -rf "$tmp"
