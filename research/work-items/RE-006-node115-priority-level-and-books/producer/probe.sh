set -euo pipefail
w=work/producer3915
export CARGO_TARGET_DIR="$PWD/$w/target"
cargo +stable build --locked --offline --quiet --manifest-path src/node115-orderbook/Cargo.toml --message-format=json > "$w/build.json"
libpath() {
  python3 -c 'import sys,json
for line in sys.stdin:
    x=json.loads(line)
    if x["reason"]=="compiler-artifact" and x["target"]["name"]==sys.argv[1]:
        print(next(p for p in x["filenames"] if p.endswith(".rlib")))' "$1" < "$w/build.json"
}
cp src/node115-orderbook/tests/priority_expiry.rs "$w/probe.rs"
cat >> "$w/probe.rs" <<'RS'
#[test]
fn producer_control() {
    for (p, window, jump) in [(None, 0.4, false), (Some(0), 0.4, true),
                              (Some(1), 0.4, true), (Some(100_000_000), 0.4, true),
                              (Some(1), 0.0, false)] {
        let mut b = Orders::default();
        let old = b.add(1, None, 1000);
        let now = PackedTime { year_ordinal: (1970 << 13) | 0x1a, seconds: 1, nanos: 1_000_000 };
        let slot = b.queue.insert_resting_at(&mut b.slab, Orders::order(2, 1000),
            p, now, window, ASSET, &mut b.total, &mut vec![],
            &mut RecordingOverflowSink::default()).unwrap();
        let prev = b.slab.get(slot).unwrap().prev;
        let key = b.queue.priority_ring.back().map(|e| (e.priority, e.timestamp));
        println!("priority={p:?} seconds={window:?} prev={prev:?} ring={key:?}");
        assert_eq!(prev, (!jump).then_some(old));
        assert_eq!(key, p.map(|v| (v, 1001)));
    }
}
RS
rustc +stable --edition=2021 --test "$w/probe.rs" -L dependency="$w/target/debug/deps" \
  --extern node115_assets="$(libpath node115_assets)" \
  --extern node115_orderbook="$(libpath node115_orderbook)" -o "$w/probe-test"
"$w/probe-test" --exact producer_control --nocapture --test-threads=1 | sed '/^$/d'
