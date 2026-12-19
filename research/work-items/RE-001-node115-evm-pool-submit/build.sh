set -eu
p=$(dirname "$0")
pool=research/work-items/RE-001-node115-evm-pool
for name in first second flip reversed grouped; do
    q=work/evm-pool-queue/first
    if [ "$name" = second ]; then q=work/evm-pool-queue/second; fi
    deps=$q/target/release/deps
    evm=$q/target/evm/release/deps
    out=work/evm-pool-submit/$name
    mkdir -p "$out"
    units=16
    if [ "$name" = grouped ]; then units=3; fi
    {
        head -n 4 "$pool-insert/insert.rs"
        echo 'use order::{Item,Tx,nonce,fee}; use std::cmp::Reverse;'
        sed -n '/^#\[inline(never)\]/,$p' "$pool-insert/insert.rs" |
            sed 's/^#\[unsafe(no_mangle)\]/#[inline(never)]/;s/^pub fn add/fn add/'
        sed -n '/^#\[cfg_attr/,/^const _:/p' "$pool-lookup/lookup.rs" |
            sed 's/^#\[unsafe(no_mangle)\]/#[inline(never)]/;s/^pub fn contains(map: \&Map/fn contains(pool: \&Pool/;s/match map {/match \&pool.rows {/;s/resolve(\&tx.1)/digest(\&tx.1)/;/^const _:/d'
        case "$name" in
            flip) sed 's/Found = 418/Found = 419/' "$p/submit.rs" ;;
            reversed) sed 's/if big { "big" } else { "small" }/if big { "small" } else { "big" }/' "$p/submit.rs" ;;
            *) cat "$p/submit.rs" ;;
        esac
    } >"$out/probe.rs"
    rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes --crate-name submit \
        -L dependency="$deps" -L dependency="$evm" --extern chrono="$(echo "$deps"/libchrono-*.rlib)" \
        --extern support="$(echo "$deps"/libsupport-*.rlib)" --extern order="$q/liborder.rlib" \
        --crate-type=rlib --emit=obj "$out/probe.rs" -Ccodegen-units="$units" \
        --remap-path-prefix="$out=probe" -Cllvm-args=-threads=3 --out-dir="$out"
done
