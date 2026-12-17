# RE-001 | Admission to the log and critical-message mutexes

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static inspection and offline Rust builds.

## Ownership

| Input | Log state | Critical-message state |
| --- | --- | --- |
| Caller | 0x1506911 | 0x150b110 |
| Object | 0x64efd00 | 0x64efeb8 |
| Initializer | 0x150c1e0 | 0x150c020 |
| Admission | 0x14c2a40 | 0x14c2b50 |
| Unused input drop | 0x14c5640 | 0x14c56b0 |
| Tracking scope | 0x154c2c0 | 0x154c4e0 |
| Tracked input drop | 0x154f450 | 0x154f890 |
| Operation | 0x1544b00 | 0x15444d0 |

The log caller loads its object through slot `0x64e0a88`. The other
caller takes the address directly. Both objects have an initializer
pointer, a static name at +8 and a lazy identity at +24 whose state
at +64 starts at 3. The operations load the owner at +80 from their
contexts and use a mutex at owner +72. See the
[critical configuration](../RE-001-node115-crit-msg-state-configure),
[lock order](../RE-001-node115-foundation-lock-order) and
[normal exits](../RE-001-node115-zero-result-wrappers) evidence.

On reentry both functions print the name, release unused allocations and
return one. Otherwise each moves 80 bytes of input beside the owner
pointer and passes true for worker allowance, with location
`base/src/lazy_mutex.rs` line 46 column 17. Both normal exits in each
tracking scope produce zero. The two admission exception tables at
`0x172b34` and `0x172b50` each match all 28 bytes. They protect the
held check, diagnostic and cold initialization. Once ownership has
passed to the tracking scope, cleanup belongs to that scope. The
[verifier](verify.py) checks both of its exceptional disposal sites
and both normal payload transfers per specialization.

## Interpretation and limits

The [driver](driver.rs) reconstructs only the object prefix and the
input ownership needed for these calls. Optional Strings model three
nullable allocation slots for logging and two for critical messages.
The last eight log bytes are opaque. The four borrowed critical fields
use the caller's observed pointer order. Field names and exact Rust
types are inferred. The initializer pointer models one word and is
never called by the probe. The operation is deliberately opaque and
the scope result is kept visible to the compiler. No operation or
payload locking behavior is credited here.

The one-unit driver gives 268 and 247 bytes with 434 raw equal
and all 423 outside relocations equal. The two unused input destructors
match at 69 and 48 bytes. The 16-unit build emits 109 and 89 bytes for
the corresponding tracking closures. Standalone inputs also have those
bytes, so the verification follows both call edges from the specialized
track function to identify each destructor. Only the 109-byte copy is
new. Six supporting bodies totaling 749 bytes agree again. The one-unit
scope bodies measure 2,854 and 2,824 versus 537 bytes each. The second
build's two 550-byte track functions are also outside this result.
[Records](records.json) preserve source bytes, target hashes, relocations,
bindings and these distinct build contexts. No full identity claim.

## Migration

The packet comes from [PR #11149](https://github.com/lalalune/hyperliquid-source/pull/11149)
at `7adac285933c50483f273e3400e0e67514ae64f7`, whose builds used edition 2024.
Both builds in the [log](validation.txt) use edition 2021 with rustc 1.95.0,
ThinLTO where the build sets it, optimization level 3 and checked overflow.
The [preparation script](edition2021.py) writes two let chains of the lock module as
nested tests, because edition 2021 has none. The object bytes are unchanged.
The two admission bodies and the input cleanups already have registry owners,
so this packet registers nothing. It is kept for the scope packets that reuse
its [driver](driver.rs) and checks. No gate change.

## Replay

Run from the repository root with the pinned offline cache.

```bash
stem=research/work-items/RE-001-node115-foundation
for i in a b; do
    w=work/lazy-admission-$i
    for pair in rate:occurrences rayon:pool; do
        CARGO_TARGET_DIR="$PWD/$w/${pair%:*}" cargo +1.95.0 build --release --locked --offline \
            --manifest-path "$stem-${pair#*:}/Cargo.toml"
    done
    bash "$stem-lazy-admission/build.sh" "$w/out" "$w/rate/release/deps" "$w/rayon/release/deps"
    python3 -B "$stem-lazy-admission/verify.py" "$w/out"
done
cargo +1.95.0 test --offline --locked --manifest-path src/node115-base/Cargo.toml
```

[Offline results](validation.txt) include the [production tests](../../../src/node115-base/tests/lock_tracking.rs)
for unused capture disposal, cross-thread independence and unwind
recovery. [Object bytes](rebuilt.hex) are from the Rust builds only.
No captured executable ran.
