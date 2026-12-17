set -euo pipefail
p=research/work-items/RE-012-node115-lock-report-collisions
w=work/lock-integration
mkdir -p "$w"
export LC_ALL=C CARGO_TARGET_DIR=$PWD/$w/target
echo "RE-012 #3911 bash $0"
rustc -V
cargo -V
python3 "$p/large-sort/trace.py" > "$w/trace.log"
cmp "$p/large-sort/offline.log" "$w/trace.log"
head -3 "$w/trace.log"
grep -E '^476(bf18|bf37|9d80|9dfa):|^rejected sign flip' "$w/trace.log"
# Replay only the static part of the parent through the collapse disassembly.
bash -c "$(sed -n '1,/^slice 477c6b0/p' "$p/replay.sh" | sed '/^export RUSTUP_TOOLCHAIN=/d')" "$p/replay.sh" > "$w/inspect.log"
diff -u <(sed -n '/^GNU objdump/,/^Before/{ /^Before/!p; }' "$p/offline.log") <(sed -n '/^GNU objdump/,$p' "$w/inspect.log")
grep -E ' (477c769|477c779|477c82d|477c83d|477c85f):' "$w/inspect.log"

# Feed the same rendered order to the independent #115 leaf model.
cp "$p/large-sort/ties.rs" "$w/leaf.rs"
cat >> "$w/leaf.rs" <<'RS'
#[test]
fn report_order() {
    let keys = ["a:b:7", "", "a", "a\0", "a/b:7", "a:b:", "a:b:07", "a:b:6",
                "a:b:7\0", "a:b:7", "a:b:70", "a:b:8", "aa", "b", "p:1",
                "p:10", "p:2", "x", "z", "é", "a:b:7"];
    let rows: Vec<_> = keys.into_iter().enumerate().map(|(i,k)| Row(k,i)).collect();
    for (input, expected) in [(rows.clone(), [0,9,20]), (rows.into_iter().rev().collect(), [20,9,0])] {
        let ids: Vec<_> = leaf(input).into_iter().map(|r| r.1).collect();
        println!("sorted tags {ids:?}");
        assert_eq!(&ids[7..10], &expected);
    }
}
RS
rustc --edition 2021 --test -O "$w/leaf.rs" -o "$w/leaf"
"$w/leaf" --test-threads=1 --nocapture report_order

d=$(mktemp -d "$w/controls.XXXXXX")
for dir in "$PWD"/src/*/; do
    [[ $dir == */net-utils/ ]] || ln -s "${dir%/}" "$d/"
done
mkdir "$d/net-utils"
cp -r src/net-utils/{Cargo.toml,Cargo.lock,src} "$d/net-utils/"
ln -s "$PWD/src/net-utils/vendor" "$d/net-utils/"
base=af655aab0831d48e5d8ded5f9c9492b155cb378c
for f in rw_lock.rs rw_lock/tests.rs; do
    git show "$base:src/net-utils/src/$f" > "$d/net-utils/src/$f"
done
for mode in before after; do
    crate=$d/net-utils
    if [[ $mode == after ]]; then crate=src/net-utils; fi
    echo "$mode (base $base)"
    (cd "$crate" && sha256sum src/rw_lock.rs src/rw_lock/tests.rs Cargo.lock)
    for feature in default profiled-lock; do
        echo "$feature"
        args=()
        if [[ $feature == profiled-lock ]]; then args=(--features profiled-lock); fi
        log="$w/$mode-$feature.log"
        cargo test --locked --offline --manifest-path "$crate/Cargo.toml" --lib "${args[@]}" rw_lock >"$log" 2>&1
        grep -E '^test result:|delay_report_keeps_the_last_drained_payload_at_21_sites' "$log"
    done
done
cp src/net-utils/src/rw_lock/tests.rs "$d/net-utils/src/rw_lock/"
for mode in ties partial drain order clean; do
    case $mode in
        ties) edit='/rows.sort_by/i\    if rows.len() > 20 { rows.reverse(); }' ;;
        partial) edit='s/swap(incoming, retained)/swap(\&mut incoming.1.count, \&mut retained.1.count)/' ;;
        drain) edit='s/std::mem::take(\&mut self.by_reader)/self.by_reader.clone()/' ;;
        order) edit='s/a.0.cmp(\&b.0)/b.0.cmp(\&a.0)/' ;;
        clean) edit='' ;;
    esac
    sed "$edit" src/net-utils/src/rw_lock.rs > "$d/net-utils/src/rw_lock.rs"
    status=0
    cargo test --locked --offline --manifest-path "$d/net-utils/Cargo.toml" --lib delay_report_keeps_the_last_drained_payload_at_21_sites >"$w/$mode.log" 2>&1 || status=$?
    echo "$mode exit $status"
    grep -E '^test rw_lock|^test result:' "$w/$mode.log"
    if [[ $mode == clean ]]; then
        test "$status" = 0
        grep -q '1 passed' "$w/$mode.log"
    else
        test "$status" = 101
        grep -q '1 failed' "$w/$mode.log"
    fi
done
