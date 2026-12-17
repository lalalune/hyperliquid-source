# RE-012 | Which duration and calendar operations control transport maintenance?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3` plus
[IP admission](../RE-012-node115-ip-admission/README.md) and the
[shared time conversion](../RE-001-node115-foundation-cadence/README.md).
Component `transport`. This change updates [Cadence::tick](../../../src/net-utils/src/ip_semaphore.rs)
and adds [boundary tests](../../../src/net-utils/src/ip_semaphore/cadence_tests.rs).
The ordinary 60-second registry interval is unchanged.

## Call and data evidence

[Replay](check.py) checks all three calls to the same target via slot
`0x64e0008`. The callers decide whether to prune idle entries at `0x4784aa8`,
check IP multipliers at `0x57d32cf` and drain lock statistics at `0x47718cf`.
Their respective containing FDEs start at `0x47849c0`, `0x57d32a0` and
`0x47718a0`. The earlier packets identify the configured delays as 60 and
5 seconds for the first two. The tracking-enabled period remains unknown.

The whole interval predicate spans `0x154ce40..0x154cfe0`. An empty date
at state +8 branches from `0x154ce59` to the store at `0x154cfbe`. Otherwise
the instructions use the following helpers, in order.

| Call | Slot | Callee | Operation | Raw equal | Equal outside displacements |
| --- | --- | --- | --- | ---: | ---: |
| 0x154ce88 | 0x64e0f70 | 0x15ed960 | seconds to duration | 521/545 | 521/521 |
| 0x154cee3 | 0x64e0f78 | 0x162a9a0 | time addition with rollover | 306/354 | 306/306 |
| 0x154cf4f | 0x64e0aa0 | 0x16290d0 | calendar day addition | 508/556 | 508/508 |

[Records](records.json) preserve full native extents and the calls in
the [rebuilt bodies](rebuilt.hex). All three helpers are existing
comparisons. Their input here is the actual IP admission build. Masks
cover only the four-byte PC32 and GOTPCREL operands, each with addend
−4. Replay resolves the math and panic targets, compares five f64 loads,
the 401 and 400 bytes at `0x46bcaa` and `0x46be3b`, and 11 Chrono source
suffixes and line and column pairs. Directory prefixes differ. These
bindings support the vendored Chrono 0.4.38 candidate without establishing
a unique crate version or a complete dependency graph.

The multiplication at `0x154ce95` and carry at `0x154cea0` form a wide
nanosecond count. The conditional moves at `0x154ceb1` and `0x154ceb8`
cap it at signed 64-bit maximum. The rollover guards at `0x154cf08` and
`0x154cf24`, and a zero date at `0x154cf55`, all select the same fallback.
Its three RIP-relative loads select date `0x7fffd6de`, seconds 86,399 and
fraction 999,999,999 at `0x4679d0`. The predicate still compares that value.
The date comparison is signed, then both time fields are unsigned.
The final branch at `0x154cfb4` requires a strictly smaller fraction
when the first two fields are equal. Only the success arm saves the sample.

## Boundary behavior and limits

The [earlier source](../RE-012-node115-ip-admission/ip-semaphore-before-utc.txt)
used Rust's panicking conversion. The lock API takes a Duration and
stores its f64 seconds. At Duration::MAX that rounds to 2⁶⁴, outside the
direct conversion range. The new code follows the same helper as #115.
The finite product is bounded to u64::MAX microseconds before the
nanosecond cap. An equal timestamp at the cap leaves state unchanged.
One nanosecond later opens the gate. This synthetic case exercises the
shared predicate. No native caller supplying that period has been observed.

Two nanosecond ties round in opposite directions across midnight.
Another test distinguishes a calendar overflow comparison from an
unconditional rejection. Chrono can encode a leap second with a fractional
word of 1,000,000,000 at the end of its final day. That is later than
the fallback. The synthetic test makes no claim that the system clock
will supply such a sample.

| Unmatched FDE | Node | Original build | Earlier source rebuilt here | Current |
| --- | ---: | ---: | ---: | ---: |
| 0x154ce40 cadence | 416 | 742 | 742 | 353 |
| 0x47849c0 timed acquisition | 825 | 1,973 | 1,952 | 1,952 |

The old acquisition body already changes size when the old module is
rebuilt here. Attribution is unresolved. Both active builds have the
same three calls in the cadence body, but use a different layout for
fallback selection and comparison. No instruction alignment or credit
is claimed for either row. The catalogue retains both as mismatches.
The earlier admission packet remains the source for the other eight
functions. This check gives no new matching bytes or gate advancement.

## Reproduce

The current comparison uses shared lock tracking. To run the commands
below with the original module and dependency pins, first follow the
[archived build instructions](../RE-012-node115-admission-diagnostics/README.md#earlier-admission-builds).

Use Rust 1.95.0 (59807616e, LLVM 22.1.2), GNU objdump 2.47, Python 3.14.10
and cached dependencies. The [locked comparison crate](../RE-012-node115-ip-admission/Cargo.toml)
keeps the original admission roots, ThinLTO, overflow checks, unwind,
jemalloc and the same source prefix remapping. Only the tests execute.

```bash
p=research/work-items/RE-012-node115-ip-admission
gate=research/work-items/RE-012-node115-utc-cadence
for d in work/transport115/a work/transport115/admit-b; do
  CARGO_TARGET_DIR="$d" RUSTFLAGS=-Csave-temps cargo +1.95.0 rustc \
    --manifest-path "$p/Cargo.toml" --offline --locked --release --bin ip-admission -- \
    --remap-path-prefix=src/../../../../src/net-utils=net_utils
  python3 -B "$gate/check.py" "$d"
done
cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml --lib ip_semaphore::cadence_tests
(cd "$gate" && sha256sum -c MANIFEST.sha256)
```

For the original cadence comparison, use the
[isolated prior tree](../RE-012-node115-client-deadlines/README.md#earlier-client-and-channel-comparisons)
and then run the commands below. The original admission verifier reports
the difference in acquisition size. The earlier-input check allows that
one difference and checks all other body hashes against the old packet.

```bash
w=work/transport115
p=research/work-items/RE-012-node115-ip-admission
tree="$w/prior"
cp -r "$p" "$tree/research/work-items/"
cp "$p/ip-semaphore-before-utc.txt" "$tree/src/net-utils/src/ip_semaphore.rs"
CARGO_TARGET_DIR="$w/clean" RUSTFLAGS=-Csave-temps cargo +1.95.0 rustc \
  --manifest-path "$tree/$p/Cargo.toml" --offline --locked --release --bin ip-admission -- \
  --remap-path-prefix=src/../../../../src/net-utils=net_utils
python3 -B research/work-items/RE-012-node115-utc-cadence/check.py "$w/clean" --earlier
```

## Later source change

The gate now matches in full. See the [evaluation order packet](../RE-012-node115-utc-cadence-order/README.md).
The comparison above was made with `ip_semaphore.rs` as of `e122cba20` and is
kept as the earlier result.

## Evidence

- Change types: non-ui
- Test results: [Validation](validation.txt) records the original panic and three passing boundary checks, 40 default tests and 87 all-feature tests in each of debug and release. The full repository run has separate failures.
- Proof of change: Both admission builds reproduce six selected call edges, the field and helper comparisons, 2,670 single-byte controls and the original global permit acquisition and cleanup comparisons.
- Runtime logs: [Offline output](validation.txt) includes the negative historical replay and four additional transport comparisons. The captured node was only read statically. No external connections were made.
