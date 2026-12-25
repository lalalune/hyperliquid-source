# RE-002 · hyper/TLS client generics from a codegen-unit sweep of the TLS harness (#3922)

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The captured binary is read statically and never executed.

## Result

Twelve uncompared `.text` FDEs now have a same-length compiled comparison window, each equal outside
relocation fields (13,263 B, 12,317 B raw-equal, 9 distinct bodies). All are upstream code; none is
first-party credit and no gate changes.

| Start | Bytes | Function (harness symbol) | Dependency | Component (caller) | Differing callees |
|---|---:|---|---|---|---:|
| `0x1557260` | 1727 | std hashbrown `RawTable::reserve_rehash` | rust-std | foundation | 3 |
| `0x1557920` | 1825 | std hashbrown `RawTable::reserve_rehash` | rust-std | foundation | 0 |
| `0x1558b60` | 1801 | std hashbrown `RawTable::reserve_rehash` | rust-std | foundation | 0 |
| `0x15597c0` | 1727 | std hashbrown `RawTable::reserve_rehash` | rust-std | foundation | 0 |
| `0x15c8150` | 1440 | hyper fork `Client::request` | vendored-crates | foundation (`0x1585050`, `0x15a0890`) | 2 |
| `0x173b210` | 1440 | hyper fork `Client::request` | vendored-crates | evm-rpc (forwarder `0x17480e0`) | 2 |
| `0x2b115e0` | 1440 | hyper fork `Client::request` | vendored-crates | node-runtime (`0x2ae7fd0`, `0x2cb37d0`) | 2 |
| `0x16d42e0` | 461 | openssl `<SslStream<S> as io::Write>::write` | vendored-crates | foundation (`0x1703690`) | 1 |
| `0x16d79c0` | 343 | futures-util `<Map<Fut, F> as Future>::poll` | vendored-crates | foundation (tokio `Core::poll` `0x16e1a70`) | 2 |
| `0x2312a80` | 29 | `drop_in_place::<tokio_native_tls::Guard<TcpStream>>` | rust-core | foundation | 0 |
| `0x29f4b00` | 252 | `drop_in_place::<tokio_native_tls::MidHandshake<TcpStream>>` | rust-core | foundation | 0 |
| `0x2aa6ae0` | 778 | `drop_in_place::<hyper Client<HttpsConnector<..>>>` | rust-core | foundation | 1 |

Windows with differing callees are compiled matches with differing callees, not relocation-qualified.
The type parameters are those of the harness build; for `0x1557260` the differing callees include
`BuildHasher::hash_one`, so its element or hasher type may differ from the harness instance. The
hashbrown copies are the one vendored inside std: their panic `Location` names
`/rust/deps/hashbrown-0.16.1/src/raw/mod.rs` (line 37, column 40), byte-equal in the node.

## What the build shows (observation)

* Harness: `RE-002-i3929-p01-openssl-bio` (hyper 0.14.16 node fork, hyper-tls 0.5.0, openssl 0.10.73,
  tokio 1.53.1), copied unchanged plus `harness/build-units.sh N TARGET`, which builds it with
  `[profile.release.package.hl_hf_probe] codegen-units = N`. offline.log builds N = 5, 7, 10, 11,
  14, 15 and passes all six object sets to the matcher, which keeps the best candidate per FDE.
* Control: the 16-unit default build gives only the three `Client::request` windows (with 2 to 4
  differing callees); the other nine need one of the swept unit counts.
* How they were found: a scratch scan of N = 3 to 32 with an owner rule for every crate, filtered
  against origin/main. Hits already on main (mostly `node115-hhinst-*`) are not registered again.

## Reproduce

    cd research/work-items/RE-002-i3922-tls-harness-unit-sweep/harness
    bash setup.sh
    for n in 5 7 10 11 14 15; do bash build-units.sh $n $TGT; cp -al $TGT/release/deps $OUT/cg$n; done
    cd .. && python3 match.py --generate $OUT/cg5 $OUT/cg7 $OUT/cg10 $OUT/cg11 $OUT/cg14 $OUT/cg15 --packet .
    python3 match.py --packet .
    python3 tools/register_census_delta.py research/work-items/RE-002-i3922-tls-harness-unit-sweep

`match.py` is the `RE-011-i3922-forwarder-timeout-poll` matcher. All numbers are in [offline.log](offline.log).
