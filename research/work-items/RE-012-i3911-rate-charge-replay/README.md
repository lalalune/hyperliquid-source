# RE-012-i3911-rate-charge-replay: does #115 fold other IPv4 spellings into one rate bucket?

- Component ID: `transport` (issue #3911)
- Target release and full SHA-256: Linux x86-64 node #115, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: origin/main `fb4f397ddf`
- Claim status: observation (emulated run of `0x59db3a0`, static reads of its callers and of the `Stream::new`
  callers). The Rust code is corrected to match it.
- Scope included:
  - `RateBuckets::<IpAddr>::charge` `0x59db3a0..0x59db6f4` (852 bytes) and its table helpers;
  - the key each of its three callers builds;
  - the peer address that the traffic registry receives through `Stream::new` `0x4784d00`.
- Excluded:
  - the UTC bucket reset (the replay keeps every row in one bucket) and table growth (the tables start with 16 slots);
  - the text of the alert line: writer `0x4e3ecc0` and logger `0x150b310` are scripted;
  - `canonical_rate_limit_ip` in `src/info-api/src/router.rs`, a separate function for another component.

  No byte window or progress gate changes.

## Question

RE-012-i3911-ip-key-cadence showed that the per-IP permit key is the address as accepted. It left open whether the
rate buckets or the traffic registry fold mapped addresses. These merged commits added such folding to net-utils:

| commit | spelling folded into the plain IPv4 key |
| --- | --- |
| 234b723118 | IPv4-mapped `::ffff:a.b.c.d` |
| dd05c8468c | NAT64 `64:ff9b::/96` |
| ac531010a4 | IPv4-translated `::ffff:0:a.b.c.d` |
| 0563c8cd13 | 6to4 `2002::/16` |
| d7deb345d4 | Teredo `2001::/32` |
| b949aa3924 | ISATAP |
| 73c2b7c104 | 6over4 |
| 73c174f2a5 | IPv4-compatible `::a.b.c.d` |
| 3295cdf961, bc80089d0f (net-utils part) | local-use NAT64 `64:ff9b:1::/48` |
| 11e2491f9a, test f30faac14a | mapped peers in `TrafficRecorder::record` |

b1a48f74fe (#12041) also replaced a NaN, infinite or negative alert threshold with 2.0 in `RateBuckets::new`.

## Observations

`verify.py` checks items 1 to 4 against the instructions and produces item 5 by interpretation. Addresses are ELF VAs.

1. **Three callers charge.** Direct calls at `0x5a5de3c` (limit 10000), `0x5a60018` (limit 1000) and `0x5a62fcf`
   (limit 1). No `.got` or data slot holds `0x59db3a0`. Each caller writes tag 0 and four IPv4 octets as the key.
2. **Charge does not inspect the address.** It copies the 17 key bytes to the exempt callback, the usage lookup
   `0x4ef76e0`, the insertion `0x4ef7fb0` and the reported set `0x4ef8bb0`. The hashes `0x4e527a0` and `0x4ecead0`
   take the same bytes.
3. **The constructor stores no alert threshold.** `0x4784130` (slot `0x64e7360`) stores tag 0 for the optional
   threshold at `0x4784553`, and the exempt callback `0x4783530` (`xor eax,eax; ret`). Charge uses a present
   threshold as it is.
4. **The traffic registry only sees IPv4.** `Stream::new` takes the address as a `u32`. All five callers
   (`0x2afb7c7`, `0x2b7877d`, `0x2cc0cbb`, `0x5a60328`, `0x5ab41c4`) test the socket address tag first. The V6 arm
   raises `ip not v4`, so an IPv4-mapped peer gets no traffic entry.
5. **Replay.** 78 charges in [vectors.tsv](vectors.tsv) execute 191 of the function's 205 instructions. The
   `spellings` script gives 11 spellings of one IPv4 address the limit 10 each: all are accepted, and each has its own
   entry. Other scripts cover the limit boundary, saturation of the total and of the multiplier product, exempt
   keys, the first and later alerts, and NaN, negative, zero and infinite thresholds. NaN never alerts. -1.0 alerts
   on any charge with a nonzero limit.

## Implementation and comparison

- `src/net-utils/src/rate_limiter.rs`: `canonical_rate_limit_ip` and its uses are removed, and `RateBuckets::new`
  keeps the threshold it is given.
- `src/net-utils/src/tcp.rs`: `TrafficRecorder::record` keys on the address it receives.
- The tests that asserted the folding are removed. `tests/rate_buckets.rs` returns to its content at 64667fec4e
  (`c5c1918a…`) and `tcp/send_traffic.rs` to the digest that two partial packets already pin.
- `src/net-utils/tests/rate_charge_115.rs` (new) replays all 78 rows through `RateBuckets` and checks that
  `RateLimiter` and `TrafficRecorder` keep the 11 spellings apart.
- `RE-012-node115-lock-profiles` compiles net-utils, so its codegen-unit partition moves. Its README records the
  new sweep. The `RE-012-node115-rw-observers` negative build is adjusted in the same way.

The Rust key type stays `IpAddr`. #115 fills it only with IPv4 at the three sites, so the V6 rows describe
the function, not traffic the node can produce.

## Reproduce

```sh
python3 -B research/work-items/RE-012-i3911-rate-charge-replay/verify.py      # --write regenerates records
CARGO_TARGET_DIR=work/target bash research/work-items/RE-012-i3911-rate-charge-replay/mutations.sh
(cd src/net-utils && CARGO_TARGET_DIR=../../work/target cargo test --offline --all-features)
(cd research/work-items/RE-012-i3911-rate-charge-replay && sha256sum -c MANIFEST.sha256)
```

Tools: Python 3 with capstone, rustc 1.95.0, offline caches only. The captured executable was not run.

## Results and limitations

- 11 of 11 byte-patch controls change the replay. 7 of 7 Rust mutations fail the test
  ([mutations.log](mutations.log)). Commands and tails are in [offline.log](offline.log).
- `tools/x86_115.py` does not decode `psubq` (`0x4ef81c2`, `0x4ef8d9f`). `verify.py` adds it in a local subclass.
- The layouts of the scripted observer and logger arguments come from their call sites, not from their bodies.
- Next question: the bucket reset at a UTC boundary, with the guard `0x5617370` executed instead of excluded.
