#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
s=research/work-items/RE-004-node115-spot-sweep
(cd "$s" && sha256sum -c MANIFEST.sha256)
# Reuse exactly the sweep's scratch assembly, flags and test fixtures.
# Stop at the first build loop and specialize the inner key projection.
packet=$p
p=$s
source <(sed '/^p=$(dirname /d; /^for pass in a b; do/,$d' "$s/check.sh")
cat "$packet/keys.rs" >>"$h/src/l1_map.rs"
sed -i 's/store.iter().map(move |(\&id, _)|/store.keys().map(move |\&id|/g' "$h/src/lib.rs"
test "$(grep -c 'store.keys()' "$h/src/lib.rs")" = 2
echo 'Fused key projection'
(cd "$h" && sha256sum src/{lib,l1_map}.rs)
args+=(--config profile.release.package.twap_views.codegen-units=6)
for mode in normal recursive running; do
    if [[ $mode == running ]]; then
        # Retain entry lookup for the second account type in this build only.
        sed -i '/black_box(sweep as/i\    black_box(Accounts::<Running>::entry_ref as *const ());' "$h/src/lib.rs"
        (cd "$h" && sha256sum src/lib.rs)
    fi
    for pass in a b; do
        dst="$out/$pass"
        deps="$dst/x86_64-unknown-linux-gnu/release/deps"
        if [[ $mode == recursive ]]; then
            cargo +1.95.0 rustc --bin view_probe "${args[@]}" --target-dir "$dst" -- -Cllvm-args=-inline-threshold=210
        else
            cargo +1.95.0 build "${args[@]}" --target-dir "$dst"
        fi
        # Cargo hard-links view_probe to the active hashed binary. Select
        # only that link's ThinLTO objects when multiple modes share a cache.
        exe=$(find "$deps" -samefile "$deps/../view_probe")
        test -f "$exe"
        set_files=("$exe".twap_views*rcgu.o.rcgu.o)
        test "${#set_files[@]}" = 6
        mkdir -p "$dst/$mode"
        cp "${set_files[@]}" "$dst/$mode/"
    done
done
for pass in a b; do
    python3 -B "$packet/trees.py" "$out/$pass/normal" "$out/$pass/recursive" "$out/$pass/running"
done
for mode in normal recursive running; do
    diff -qr "$out/a/$mode" "$out/b/$mode"
    echo "Two identical twap_views object sets ($mode)"
done
(cd "$packet" && sha256sum map.rs)
source <(sed -n '/^sed -n /,$p' "$s/check.sh" |
    sed '/^echo .*>>.*lib.rs/i cat "$packet/map.rs" >>"$h/src/lib.rs"')
