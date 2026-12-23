# RE-012-i3911-ip-key-cadence: does #115 fold IPv4-mapped peers into one permit key, and does a clock step back make the cadence due?

- Component ID: `transport` (issue #3911)
- Target release and full SHA-256: Linux x86-64 node #115, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: origin/main `4bad4feee3`
- Claim status: observation (static reads of the key path, and an emulated run of the gate `0x154ce40`).
  The Rust code is corrected to match it.
- Scope included:
  - how the 17-byte `IpAddr` key reaches the per-IP registry lookup `0x476bf70`, from both acquisition sites
    (consensus RPC `0x2afa691`, gossip RPC `0x5a60136`);
  - the UTC cadence gate `0x154ce40..0x154cfe0` (`Cadence::tick`) on clock steps backwards.
- Excluded:
  - the registry lookup's own hashing;
  - `RateBuckets::charge` (`0x59db3a0`) internals, and the `canonical_rate_limit_ip` uses in
    `rate_limiter.rs` and `TrafficRecorder::record` (`tcp.rs`, 11e2491f9a);
  - the text of the gossip RPC skip log. `src/node-runtime/src/gossip_rpc.rs:155` already refuses non-V4 peers
    before admission, but its error text differs from the #115 line.

  No byte window or progress gate changes.

## Question

Two merged commits changed `src/net-utils/src/ip_semaphore.rs` without #115 evidence:

- c7c32048cb "canonicalize Pool::acquire so ConsensusRpcAdmission shares mapped and plain IPv4 limits";
- 92ba9612c0 "a clock step backwards does not stall the cadence check". Its test came in 77c94d6dea.

The first commit (together with the `try_acquire` and `ip_in_use` lines of 92ba9612c0) keys the per-IP registry on
`canonical_rate_limit_ip(ip)`. It also changed the source column of the `Location` at line 37 (51 to 71). The
second commit makes `Cadence::tick` due, and re-anchors it, whenever the new sample is earlier than the stored one.
On origin/main these changes break `tests/ip_registry_promotion.rs`, which holds v4 and v4-mapped keys as distinct.
They also break the probes that compile `ip_semaphore.rs` by path:
`RE-012-node115-utc-cadence-order` fails with `cannot find rate_limiter in crate`.

## Observations (verify.py, part A: static)

All addresses are ELF VAs. FDE extents come from `.eh_frame`.

1. **Consensus RPC** (`0x2afa140..0x2afae1e`). At `0x2afa5ff` the code tests the `SocketAddr` tag (`cmp r13w, 1`):
   - V6 (`0x2afa606..0x2afa630`): it copies the 16 address bytes to `rsp+0xa9` and sets tag 1;
   - V4 (`0x2afa669`): it copies 4 bytes and sets tag 0.

   It then calls `[0x64e7528]` (RELATIVE to `0x4770f40`, `Pool::acquire`) with `rdx = rsp+0xa8`. No instruction
   between the tag test and the call compares the address bytes. In Rust terms this is `peer.ip()`, without
   `to_canonical`.
2. **`Pool::acquire`** (`0x4770f40..0x47710d9`). `rdx` is not written before `0x4770fc5`, which stores it at
   `rsp+0x30`. The struct at `rsp+0x28` is passed as `rdx` to `0x4774c50` (call at `0x4770fe7`).
3. **Diagnostic wrapper** (`0x4774c50..0x4774eab`). `r14 = rdx` (`0x4774c61`) is the only write of `r14` apart
   from the epilogue. Both provider calls (`0x4774e09`, `0x4774e4f`) are preceded by
   `mov rcx, [r14+8]` (the key pointer), and `rcx` is not rewritten before the calls.
4. **Provider** (`0x47849c0..0x4784cf9`). `r14 = rcx` (`0x47849d6`) is the only write of `r14`. The only reads
   through `r14` are at `0x4784ac2` and `0x4784acb`. They copy 1 + 16 bytes verbatim to `rsp`, which is passed as
   `rdx` to the lookup `0x476bf70` (`0x4784ae0`).
5. **Gossip RPC** (`0x5a5e290..0x5a60a43`).
   - `0x5a5fdf0` tests the address tag. The V6 branch formats the literal at `0x43d26e` (length byte 50, then
     `incoming gossip rpc request does not have v4 addr `, an argument marker and `, skipping`). It then jumps to
     `0x5a60025`, past both the rate charge and the acquisition.
   - The V4 branch stores 4 bytes and tag 0 at `rsp+0x8f`.
   - `RateBuckets::charge` (`0x5a60018`, `rsi = rsp+0x8f`) and the acquisition (`0x5a60136`, `rdx = rsp+0x8f`) use
     that key. The acquisition block `0x5a600bf..0x5a6013c` is entered only from `0x5a6001f`. Its two lock slow
     paths `0x5a60482..0x5a604a5` are entered only from the block (`0x5a600d0`, `0x5a6011a`).
   - An IPv4-mapped IPv6 gossip peer is therefore skipped, not folded into its IPv4 key.

Result: on #115 the per-IP key is the address exactly as accepted. `192.0.2.7` and `::ffff:192.0.2.7` are
different keys, each with its own per-IP limit, at the consensus RPC listener. At the gossip RPC listener the
mapped spelling is refused before admission.

## Observations (verify.py, part B: `0x154ce40` executed)

`tools/x86_115.py` runs the whole gate with its three real helpers:

- `0x15ed960` (seconds to duration, slot `0x64e0f70`);
- `0x162a9a0` (time addition, slot `0x64e0f78`);
- `0x16290d0` (calendar days, slot `0x64e0aa0`).

Inputs are a chrono 0.4.38 `NaiveDateTime` layout: state `+0` interval `f64`, `+8` date (0 = none), `+0xc`
seconds, `+0x10` fraction. The model's maximum equals the 12-byte literal at `0x4679d0`
(`0x7fffd6de, 86399, 999999999`, that is 262142-12-31 23:59:59.999999999).

There are 19 rows in [vectors.tsv](vectors.tsv):

| | #115 | restored Rust (`prev + interval < now`) | 92ba9612c0 (`now < last \|\|` that) |
| --- | ---: | ---: | ---: |
| rows equal to #115 | 19 | 19 | 11 |

All 8 rows that differ are clock steps backwards. Examples: 1 ns, 1 s, 1 h, across midnight, one day, and the
saturated-deadline case. On every one of them #115 returns not due and keeps the stored sample (the store at
`0x154cfbe` is skipped). The comparisons are `0x154cf74`/`0x154cf9b` (date, signed), `0x154cfa7` (seconds) and
`0x154cfb2` (fraction). They compare the deadline with the current sample only. The gate never compares the
current sample with the previous one. The three overflow rows reach the literal-maximum path `0x154cf86`, and only
those rows do.

Six single-byte mutations of the gate must each change at least one row, and 6 of 6 do:

- `setl` to `setg` at both date compares;
- `setb` to `seta` at the seconds compare;
- `jb` to `jbe` at the fraction compare;
- skipping the store;
- the none-date branch sent to "not due".

The rebuild in `RE-012-node115-utc-cadence-order` gives a second, byte-level check. On origin/main it does not
compile. With the restored source it gives 416/416 bytes linked-equal (392 before linking, 6 fields), with all six
form controls as recorded. The 92ba9612c0 predicate alone (with the canonical lines removed so that it compiles)
gives a 453-byte `Cadence::tick`, against the 416-byte FDE.

## Implementation and comparison

The change restores the evidenced code:

- `src/net-utils/src/ip_semaphore.rs` is restored byte-for-byte to its state before 92ba9612c0
  (SHA-256 `fe5eb83d…`). That removes `canonical_rate_limit_ip` from `Pool::acquire`,
  `IpSemaphore::try_acquire`, `try_acquire_owned` and `ip_in_use`, and restores `Some(_) => passed(...)` in
  `Cadence::tick`. Line 37 column 51 matches the `Location` cited in RE-012-node115-ip-admission again.
- `src/net-utils/src/ip_semaphore/tests.rs` (`5a43dff3…`) and `src/net-utils/src/tcp/admission/rpc.rs`
  (`f887f107…`) are restored to their state before c7c32048cb. Those commits added tests that assert the
  non-#115 behaviour.
- `src/net-utils/src/ip_semaphore/cadence_tests.rs`: 77c94d6dea's `a_clock_step_backwards_is_due_and_reanchors` is
  replaced by `a_clock_step_backwards_is_not_due_and_keeps_the_baseline`, which uses the rows above.
- `src/net-utils/tests/ip_key_115.rs` (new) checks two things: mapped and plain IPv4 hold separate 4-permit
  consensus RPC limits, and `IpSemaphore` counts each spelling separately.
- Manifest pins return to the restored digests in `RE-012-i3911-a-pool`, `RE-012-node115-ip-admission`,
  `RE-012-node115-pool-constructor` and `RE-012-node115-rw-observers`. The pin in `RE-012-node115-utc-cadence`
  moves to the new `cadence_tests.rs`. These packets' replays were re-run (see [offline.log](offline.log)).
- The restore moves the codegen-unit partition of the `RE-012-node115-lock-profiles` probe. At 14 units its
  `replay.py` stops with `KeyError: 428`. A sweep finds 8 and 17 units reproducing the recorded report, and 8 did
  so on unmodified main as well. That probe's `Cargo.toml` now uses 8 units, recorded in its README. The
  rw-observers README block (pass a) then prints the report retained in its `main-replay.log`.

[mutations.sh](mutations.sh) re-applies each reverted behaviour and requires a grounded test to fail. The result
is 3 of 3 ([mutations.log](mutations.log)):

- canonical key in `Pool::acquire`;
- canonical key in `try_acquire`/`ip_in_use`;
- re-anchor on a step back.

## Reproduce

```sh
python3 -B research/work-items/RE-012-i3911-ip-key-cadence/verify.py      # --write regenerates records
CARGO_TARGET_DIR=work/target bash research/work-items/RE-012-i3911-ip-key-cadence/mutations.sh
(cd src/net-utils && CARGO_TARGET_DIR=../../work/target cargo test --offline --all-features)
p=research/work-items/RE-012-node115-utc-cadence-order
for b in utc-cadence forms; do CARGO_TARGET_DIR=work/cadence-fix RUSTFLAGS=-Csave-temps cargo +1.95.0 rustc \
  --manifest-path $p/Cargo.toml --offline --locked --release --bin $b; done
python3 -B $p/rebuild.py work/cadence-fix
(cd research/work-items/RE-012-i3911-ip-key-cadence && sha256sum -c MANIFEST.sha256)
```

Tools: Python 3 with capstone, rustc 1.95.0, offline caches only. The captured executable was not run. Only
`0x154ce40` and its three helpers were interpreted, on scripted memory.

## Results and limitations

- The key path and the gate are observed for the two listeners that acquire permits. Other uses of
  `canonical_rate_limit_ip` in net-utils (`RateBuckets` facade, `TrafficRecorder`) are not checked here.
  `RateBuckets::charge` gets the same raw key at `0x5a60018`, but its internals and the facade's other callers
  are out of scope.
- The node-runtime gossip RPC refuses non-V4 peers before admission, as #115 does (`gossip_rpc.rs:155`). Its
  message ("gossip rpc requires IPv4") is not the #115 log line, and that difference is not corrected here.
- Next question: does `0x59db3a0` or any caller of the `RateBuckets` facade fold mapped addresses? If not, the
  same correction applies to `rate_limiter.rs` (d2df247734 and related commits).
