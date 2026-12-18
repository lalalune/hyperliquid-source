#!/bin/bash
# Instantiate the second set of writers under a borrowed sequence root.
# Each repeat uses its own fresh Cargo target. Keep just the named CGU objects.
set -eu
root=$1
for pass in first repeat; do
    target=$root/slice-target-$pass
    for variant in v12 ord; do
        flags=()
        prefix=
        if test "$variant" = v12; then
            flags=(-Cllvm-args=-inline-threshold=125)
        else
            prefix=order-
        fi
        for market in Perp Spot; do
            case $market in
                Perp) omit=Spot ;;
                Spot) omit=Perp ;;
            esac
            d=$root/slice-$prefix$pass-$market
            mkdir "$d"
            cp -R "$root/$prefix$pass-$market/harness" "$d/"
            h=$d/harness
            sed -i 's/f::<Vec<(u64, TwapOrder<\([A-Za-z]*\)>)>>/f::<\&[(u64, TwapOrder<\1>)]>/' "$h/src/main.rs"
            grep -Fq "f::<&[(u64, TwapOrder<$market>)]>" "$h/src/main.rs"
            # Retain each fresh monomorphization independently.
            touch "$h/start"
            RUSTFLAGS='-C save-temps' cargo +1.95.0 rustc --release --offline --locked -j 4 \
                --target-dir "$target" --bin named --manifest-path "$h/Cargo.toml" -- \
                -Cmetadata=borrow"$variant$omit" "${flags[@]}"
            mkdir -p "$d/target/release/deps"
            find "$target/release/deps" -name 'named-*.named.*.rcgu.o' -newer "$h/start" \
                -exec cp {} "$d/target/release/deps/" \;
        done
    done
done
