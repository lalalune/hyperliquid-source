#!/bin/bash
# Run only reconstructed pure transformations and serde_json serialization.
set -euo pipefail
out=$(realpath "$1")
deps=$out/target/release/deps
root=$out/src/net-utils/src/tcp/asynchronous
harness=$out/check.rs
cat >"$harness" <<'RS'
use std::net::Ipv4Addr;
use serde::{Serialize, Serializer};

#[derive(Clone, Copy)]
enum Direction { In, Out }
type Key = (Ipv4Addr, u16, Direction);
struct RegistryKey(Key);
RS
sed -n '/^impl Serialize for RegistryKey {/,/^}/p' "$root/logs.rs" >>"$harness"
sed -n '/^struct RateKey(/,/^fn sort_traffic(/p; /^fn sort_traffic(/,/^}/ { /^fn sort_traffic(/!p; }' \
    "$root/reporting.rs" >>"$harness"
cat >>"$harness" <<'RS'

#[test]
fn endpoints() {
    for port in 0..=u16::MAX {
        let ip = Ipv4Addr::new(1, (port >> 8) as u8, port as u8, 255);
        for (tag, name) in [(Direction::In, "In"), (Direction::Out, "Out")] {
            let expected = format!(r#"["{name}","{ip}",{port}]"#);
            assert_eq!(serde_json::to_string(&RegistryKey((ip, port, tag))).unwrap(), expected);
        }
    }
}

#[test]
fn signed_rank_and_stable_ties() {
    let sign = 1u64 << 63;
    let bits = [0u64, 1, 0x3ff0000000000000, 0x7fefffffffffffff, 0x7ff0000000000000,
                0x7ff0000000000001, 0x7ff8000000000000, u64::MAX >> 1];
    let values: Vec<_> = bits.into_iter().flat_map(|b| [b, b | sign]).collect();
    for n in [0, 1, 2, 19, 20, 21, 64, 65, 256, 257, 1025] {
        let mut rows: Vec<_> = (0..n).map(|i| {
            let rate = f64::from_bits(values[(i * 11 + 3) % values.len()]);
            ((Ipv4Addr::LOCALHOST, i as u16, Direction::Out), rate)
        }).collect();
        let mut expected: Vec<_> = rows.iter().map(|(k,v)| (k.1, v.to_bits())).collect();
        expected.sort_by_key(|&(_, b)| if b & sign != 0 { b } else { b ^ (sign-1) });
        sort_traffic(&mut rows);
        assert!(rows.iter().map(|(k,v)| (k.1, v.to_bits())).eq(expected));
    }
}
RS
serde=("$deps"/libserde-*.rlib)
json=("$deps"/libserde_json-*.rlib)
rustc +1.95.0 --edition=2024 --test "$harness" -Copt-level=3 -Clto=thin -Ccodegen-units=2 \
    -Coverflow-checks=yes -L "dependency=$deps" --extern "serde=${serde[0]}" \
    --extern "serde_json=${json[0]}" -o "$out/check"
"$out/check"
