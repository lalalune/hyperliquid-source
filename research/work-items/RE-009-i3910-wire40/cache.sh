#!/usr/bin/env bash
# Run at the pinned repository root with an offline Cargo cache.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
base=$PWD
sha256sum --check "$p/tests-before.sha256"
tmp=$(mktemp -d)
echo "Private replay in $tmp"
h=src/node115-db/archive-block
mkdir -p "$tmp/$h"
for dir in src src/node115-db; do
    for entry in "$dir"/*; do
        if [[ "$entry" != src/node115-db && "$entry" != "$h" ]]; then
            ln -s "$base/$entry" "$tmp/$entry"
        fi
    done
done
while read -r digest file; do
    case "$file" in
        "$h"/*|research/*) cp --parents "$file" "$tmp" ;;
    esac
done < "$p/tests-before.sha256"
cd "$tmp"
export CARGO_INCREMENTAL=0 CARGO_PROFILE_TEST_DEBUG=0
check_archive() {
    cargo +1.95.0 test -j1 --offline --locked --manifest-path "$h/Cargo.toml" "$@"
}
sed -n '/^diff --git .*tests\/admission.rs/,$p' "$p/cache.patch" | patch -f -p1
if check_archive --test admission archive_conversion_returns_populated_transaction_hashes \
        -- --exact >negative.log 2>&1; then
    echo "Unexpected pass for the lazy conversion" >&2
    exit 1
fi
grep -F 'left: [1, 1, 1, 1, 1]' negative.log
grep -F 'right: [0, 0, 0, 0, 0]' negative.log
sed '/^diff --git .*tests\/admission.rs/,$d' "$p/cache.patch" | patch -f -p1
sha256sum --check "$p/tests-after.sha256"
rustfmt +1.95.0 --edition 2024 --check "$h/checked.rs" "$h/tests/admission.rs"
check_archive -- --test-threads=1 2>&1 | tee positive.log
