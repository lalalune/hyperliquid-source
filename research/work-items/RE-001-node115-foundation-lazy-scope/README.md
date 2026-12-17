# RE-001 | Tracking a lazy operation through normal return and unwind

Linux node #115 x86-64, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF inspection and offline Rust builds.

## Operation lifetime

The [lazy admissions](../RE-001-node115-foundation-lazy-admission)
pass true for worker allowance to `0x154c2c0` and `0x154c4e0`.
Each scope reads the detection byte at +32. A zero value bypasses
tracking and still calls its operation. With tracking enabled the
log case acquires through `0x15d40f0` and the critical-message case
through `0x15d46d0`. Both then skip the Rayon check for these callers.
Normal tracked completion releases the guard through `0x156f3b0`.
The return zero at +423 is shared by both paths.

The [comparison](verify.py) binds both transfers per scope to the
same operation and checks both copies of the release and input cleanup
calls. Each 52-byte exception table is identical to the corresponding
target table. An acquisition failure goes to +443 and releases the
input. The diagnostic branch has a separate snapshot cleanup at +462.
The operation call at +398 unwinds to +497, which releases the guard
without disposing of an already transferred input. The untracked call
at +418 has no local cleanup. The two tables start at `0x179960`
and `0x179994`.

## Rebuild

The earlier one-unit builds in the admission packet inlined more code.
Their 16-unit build had 550-byte tracking bodies with a tail transfer
on the bypass path. The [build](build.sh) now specializes a copy of
[LockId tracking](../../../src/node115-base/src/lock_id.rs) to a unit
operation with a zero status returned after either call. It drops the
violation vector at the TLS boundary and keeps the tracking method
out of line. The [normal return evidence](../RE-001-node115-zero-result-wrappers)
motivates that specialization. The admission driver supplies the
owned captures. Both application operations remain opaque. Their
five-byte local jumps differ from 2,184 and 1,211 target bytes.

Two 537-byte tracking FDEs agree, with 886 raw bytes equal and
868 of 868 equal outside relocation and relaxation fields. The
two worker TLS instructions use the existing GOT-to-local-exec
rule, checking the rewrite and -0x488 displacement separately.
Each body has 25 operand bindings. The [records](records.json)
also preserve 15 rechecked helpers. Two distinct snapshot symbols
produce identical object bytes and relocation lists for `0x15d3300`.
Only the two tracking scopes receive credit. See [raw bytes](rebuilt.hex)
and [offline output](validation.txt).

## Repaired source

The first replay failed on the rechecked acquisition closure at `0x15d40f0`,
1,563 bytes against 1,501. The edition was not the cause. The tracked
`LockLocation` had become generic since the earlier packets were recorded, and
in Rust 1.95 a derived `Copy` on a generic type loses the trivial clone. The
stack copy in the recursion report became a loop instead of one memcpy. The
[lock module](../../../src/node115-base/src/lock_id.rs) now keeps the tracked
records concrete and leaves the generic forms in its `diagnostic` module. The
closure is 1,501 bytes again under editions 2021 and 2024. The
[acquisition](../RE-001-node115-foundation-lock-acquire/) and
[worker](../RE-001-node115-foundation-lock-worker/) comparisons, which had also
stopped matching, pass their byte checks again.

## Migration

The packet comes from [PR #11149](https://github.com/lalalune/hyperliquid-source/pull/11149)
at `7adac285933c50483f273e3400e0e67514ae64f7`, whose builds used edition 2024.
Both builds in the [log](validation.txt) use edition 2021 with rustc 1.95.0,
ThinLTO where the build sets it, optimization level 3 and checked overflow.
The [preparation script](../RE-001-node115-foundation-lazy-admission/edition2021.py) writes two let chains of the lock module as
nested tests, because edition 2021 has none. The object bytes are unchanged.
Registered as two first-party Foundation windows (1,074 bytes). No gate change.

## Replay

Run from the repository root with the pinned offline cache.

```bash
stem=research/work-items/RE-001-node115-foundation
for i in a b; do
    w=work/lazy-scope-$i
    for pair in rate:occurrences rayon:pool; do
        CARGO_TARGET_DIR="$PWD/$w/${pair%:*}" cargo +1.95.0 build --release --locked --offline \
            --manifest-path "$stem-${pair#*:}/Cargo.toml"
    done
    bash "$stem-lazy-scope/build.sh" "$w/out" "$w/rate/release/deps" "$w/rayon/release/deps"
    python3 -B "$stem-lazy-scope/verify.py" "$w/out"
done
cargo +1.95.0 test --offline --locked --manifest-path src/node115-base/Cargo.toml
```

The [tests](checks.rs) exercise tracked and bypass calls, zero status,
worker allowance and exactly-once disposal across two panic paths.
No captured node execution, payload equivalence or component-wide
identity is claimed.
