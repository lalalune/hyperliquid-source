# RE-001 | Which samples reach the bucket observer reports?

Foundation, Linux x86-64 node #115 only. SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `043140db1f03cf49f10d462436a5f385ad28abb3`. Static analysis and
offline Rust replay. No captured execution. This continues the
[bucket wrappers](../RE-001-node115-foundation-bucket-run/README.md),
[product clamps](../RE-008-observer-value-range-115/README.md) and
[day totals](../RE-008-observer-day-totals-115/README.md).

## Observation and implementation

The [aggregation code](../../../src/node115-base/src/bucket_guard/observer.rs)
takes a supplied UTC clock. The field names below are inferences from the
loads, stores, call sites and constants pinned by [verify.py](verify.py).

* The constructor at `0x1548bb0` reads the clock twice. The first reading
  anchors the interval and day elapsed times, the second supplies the reset
  date. It sets 2,000 at +0x1f8, 30 seconds at +0x220 and clears +0x25c.
  At `0x1547541` count zero exits before the clock. A changed date clears
  the ring and daily totals but leaves the pending interval intact.
* With +0x25c set the count is multiplied by 50 with saturation. Both sets
  of totals add this count and one call with saturation. A nonfinite or
  negative product contributes zero. An overflowing sum becomes 2^64.
  Starting from empty totals, each nonempty window has a positive count
  and finite nonnegative sum. Synthetic corrupt internal states that cannot
  arise through the Rust API are outside this claim.
* The ring at +0x40 pushes each unweighted value to the front and truncates
  at `0x15477cd`. The vector at +0x60 appends only while below the limit
  (`0x15478a0`). The maximum uses MAXSD even after that vector fills.
  Ties and unordered comparisons select the current value. A window ends
  strictly after its deadline and includes the triggering call. The new
  anchor is that call's timestamp. The last successful count pair also
  goes to +0x10 in the ELF. The Rust API returns the report to its caller.
* The interval uses floor indices 50n/100 and 95n/100. At least ten daily
  samples enable a separate report with 50, 90 and 95 percent indices.
  The compare at `0x14c72a2` and the pivot at `0x154fbd0` use unsigned
  keys with a set sign bit for positive encodings and inverted bits for
  negative encodings. This orders signed zero and NaN payloads. The sample
  mean and deviation use the sorted raw samples. The squared differences
  divide by n−1 before square root (`0x154846a`, `0x1548610`, `0x1548733`).
  Nonfinite squares suppress the day report. Total mean uses all weighted
  observations of the day. The day rate multiplies that rounded mean by
  the count before dividing by elapsed seconds.
* At `0x15486ee` the retained length above +0x238 causes a call through
  `0x64e1018` with the day origin and 600 seconds. Its returned timestamp
  has no observed consumer on this path. The threshold does not truncate
  either vector here. The complete callee `0x1570f30` implements the same
  saturating deadline arithmetic as the inlined interval check. The Rust
  code uses this helper for the interval. It caps nanoseconds at i64::MAX
  and uses the maximum calendar timestamp on date overflow.

## Comparison and limits

[Records](records.json) include offsets into [raw rebuilt text](rebuilt.hex).
The comparison takes whole .eh_frame FDEs and whole ELF FUNC sections.
Only the four bytes of each PC32, PLT32 or GOTPCREL displacement are
masked. The verifier resolves all 29 displacements, including the unwind
import and all twelve bytes of the anonymous maximum-date literal.
That literal is labelled by value because LLVM's local suffix changed
between output directories. The deadline's three callees also match under
relocation masks as supporting evidence. Their nested operands remain
separate. Neither linked-image equality nor a completion gate is claimed.

The deadline adds 286 first-party bytes. The deque collect, median pivot
and stable eight-element sort add 1,789 library bytes. Both 277-byte stable
sort drivers were already registered. The two paths share target leaf
addresses. We trace the corresponding source calls separately and count
each target once. Parent membership for the unmatched sort routines is
inferred from the call chains. The 1,856-byte drift bodies rebuild at
1,887 and 1,888 bytes, partition at 1,791 vs 1,839, insertion at 198 vs
215, four-element sort at 350 vs 372. The 886-byte small sort has 15
unequal bytes outside relocations. The code keeps these differences.
The 5,747-byte record FDE includes stream handling and additional state.
The Rust aggregation and daily summary bodies measure 1,629 and 1,290
bytes separately. Network scaling, writer construction, JSON encoding,
the cached pair and complete observer identity remain open.

## Offline replay

Use empty directories with Rust 1.95.0. The [build](build.sh) uses the
locked map replay dependencies and a 16-unit PIC library linked with ThinLTO
and LLVM inline threshold 205. [Validation](validation.txt) includes both
runs and [six boundary tests](../../../src/node115-base/tests/observer.rs).

```sh
p=research/work-items/RE-001-node115-foundation-observer
for rep in c d; do
    w=work/observer-$rep
    CARGO_TARGET_DIR="$PWD/$w/base" cargo +1.95.0 build --release --offline --locked -j2 \
        --manifest-path research/work-items/RE-001-node115-foundation-map-helpers/Cargo.toml --bin map-probe
    bash "$p/build.sh" "$w/replay" "$w/base/release/deps"
    python3 -B "$p/verify.py" "$w/replay"
done
cargo +1.95.0 test --locked --offline --manifest-path src/node115-base/Cargo.toml --test observer
```
