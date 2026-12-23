#!/usr/bin/env bash
set -eu
p=research/work-items/RE-008-node115-i3928-a
d=$(mktemp -d "$PWD/work/i3928-a.XXXXXXXX")
trap 'rm -rf "$d"' EXIT
export CARGO_TARGET_DIR="$PWD/work/i3928-a-target" CARGO_PROFILE_TEST_DEBUG=0
export I3928="$d"
python3 -B "$p/oracle.py" > "$d/filter.log"
diff -u "$p/filter.log" "$d/filter.log"
mkdir -p "$d/src/hl-node"
ln -s "$PWD/research" "$d/research"
ln -s "$PWD/src/hl-node/vendor" "$d/src/hl-node/vendor"
cp -R src/hl-node/{Cargo.lock,src} "$d/src/hl-node/"
sed "s|path = \"../|path = \"$PWD/src/|g" src/hl-node/Cargo.toml > "$d/src/hl-node/Cargo.toml"
cp "$p/restart.rs" "$d/src/hl-node/src/"
echo '#[cfg(test)] #[path="restart.rs"] mod i3928;' >> "$d/src/hl-node/src/engine.rs"
run_test() {
    cargo +1.95.0 test -j2 --offline --locked --lib --manifest-path "$d/src/hl-node/Cargo.toml" engine::i3928::restart -- --exact --nocapture
}
run_test >"$d/result" 2>&1 || { tail -50 "$d/result"; exit 1; }
grep -q 'test result: ok. 1 passed' "$d/result"
sed -n '/^running 1 test/,$p' "$d/result"
# A second, fresh checkpoint path for the reservation-release mutant.
mkdir "$d/control"
cp "$d/filter.log" "$d/control/"
export I3928="$d/control"
sed -i 's/reserved.pending_count > 1/reserved.pending_count > 2/' "$d/src/hl-node/src/restart.rs"
if run_test >"$d/mutant" 2>&1; then
    echo "reservation mutant survived" >&2
    exit 1
fi
grep -F 'future reservation lost' "$d/mutant"
grep -F 'test result: FAILED. 0 passed; 1 failed' "$d/mutant"
