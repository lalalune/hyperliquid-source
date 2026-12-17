# From repository root, substitute one wrong operation in a private copy.
set -euo pipefail
mkdir -p work
tmp=$(mktemp -d work/abci-handoff.XXXXXXXX)
trap 'rm -rf -- "$tmp"' EXIT
s=src/node115-abci
copy=$tmp/$s
mkdir -p "$copy/tests"
cp -R "$s"/{Cargo.toml,Cargo.lock,src} "$copy/"
cp "$s/tests/checkpoint_execution.rs" "$copy/tests/"
for dep in node115-base $(awk -F'"' '/^name = "node115-/ { print $2 }' "$s/Cargo.lock"); do
    [[ $dep != node115-abci && -d src/$dep ]] || continue
    ln -s "$PWD/src/$dep" "$tmp/src/$dep"
done
export CARGO_TARGET_DIR="$PWD/$tmp/target" CARGO_INCREMENTAL=0 CARGO_PROFILE_TEST_DEBUG=0
f=src/engine/checkpoint_queue.rs
for case_name in rollback reservation notification busy ordering digest; do
    cp "$s/$f" "$copy/$f"
    case $case_name in
        rollback) sed -i '/auxiliary.fetch_sub/d' "$copy/$f";;
        reservation) sed -i 's/checked_add(2)/checked_add(1)/' "$copy/$f";;
        notification) sed -i 's/fetch_or(2/fetch_or(1/' "$copy/$f";;
        busy) sed -i 's/fetch_or(2, SeqCst) == 0/fetch_or(2, SeqCst) \& 2 == 0/' "$copy/$f";;
        ordering) sed -i '/notification.swap/d; /wake();/a\                queue.notification.swap(0, SeqCst);
        ' "$copy/$f";;
        digest) sed -i 's/record\[8\.\.\]\.copy_from_slice(\&self.linked_digest)/record[8..].copy_from_slice(\&self.raw_digest)/' "$copy/src/engine.rs";;
    esac
    echo "$case_name"
    status=0
    cargo +1.95.0 test --offline --locked --manifest-path "$copy/Cargo.toml" \
        --test checkpoint_execution checkpoint_queue -- --test-threads=1 > "$tmp/log" 2>&1 || status=$?
    if [ "$status" != 101 ] || ! grep -q '^test result: FAILED' "$tmp/log"; then
        cat "$tmp/log"
        exit 1
    fi
    grep -E 'FAILED|panicked|left:|right:' "$tmp/log"
done
