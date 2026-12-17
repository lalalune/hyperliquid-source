# RE-001 | Registration retry, generated name and suffix

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline `043140db1f03cf49f10d462436a5f385ad28abb3` plus integrated changes.

## Local-exec TLS fields

The complete 912-byte FDE at `0x1501360` and the rebuilt generator have
three local-exec TLS displacements. At offsets 18, 41 and 810 the object
uses R_X86_64_TPOFF32 with addends 8, 0 and 0 against one 16-byte
THREAD_RNG_KEY. The shared comparator masks these fields. This verifier
checks the TLS symbol, section, size and addends, places base -0x4a8 plus
the addend and requires the exact linked value. It rejects a wrong base,
addend, placeholder or instruction at each of the three sites.

## Three complete FDEs

The [strict constructor and release](../RE-001-node115-foundation-registration/README.md)
replay with the same [token](../../../src/node115-base/src/registration/token.rs).
Its 887-byte retry probe used a function pointer. Here a concrete function
item with no captured arguments reaches the suffix routine through the
same indirect call form as #115. One joined key and one optional suffixed
retry use the same 32-byte lock and tree. At `0x1560b80` the failed
insertion has already unlocked before the suffix is computed. A second
collision reaches singleton_set.rs line 34 column 13.

The [suffix](suffix.rs) keeps the generated name alive while hashing the
owned Debug rendering. Borrowing the rendering instead produced 588 bytes.
The two calls to `0x15709f0` send the quoted bytes and a separate 0xff.
This reproduces the behavior of the [explicit-input model](../../../src/node115-base/src/registration.rs).
The [generator](generator.rs) holds the thread RNG across the time read,
format and space replacement, matching the [independent static trace](../RE-012-generated-name-115/README.md).
The ready flag at FS:-0x4a0 is eight bytes after the pointer at FS:-0x4a8.
Both the direct fast path and lazy initializer use that same base.
At `0x15013b5` the rebuilt fork counter names an eight-byte zero-initialized
object at the operand corresponding to `0x64fff30`. The selected rand 0.8.5
and rand_chacha candidates reproduce the lazy initializer, reseed,
wide refill and reference cleanup. Upstream version identity stays open.

| Entry | Bytes | Raw equal | Bound fields |
| --- | ---: | ---: | ---: |
| Retry 0x1560ab0 | 895 | 708 | 47 |
| Suffix 0x1564620 | 581 | 546 | 10 |
| Name 0x1501360 | 912 | 808 | 26 |

The [records](records.json) and [raw rebuild](rebuilt.hex) agree across two
offline builds. All 2,056 bytes outside the 83 four-byte fields match.
Ten supporting bodies reproduce earlier coverage. At the clock edge
`0x64e0990` the target goes directly to `0x1629690`. This build uses a
six-byte tail jump to Chrono's Utc::now, which is 264 bytes against 261.
Calling Utc::now().naive_utc() directly from the generator produced 934
bytes. These differences, downstream bindings, global RNG initialization
and whole Foundation identity remain open.

## Replay

[Validation](validation.txt) includes the second-collision cleanup test,
the concurrent claim test and mutation controls. The tests execute only
locally built Rust with supplied suffixes. No captured executable or
chain state was used. New code is MIT. Upstream dependencies keep their
respective terms.

```sh
p=research/work-items/RE-001-node115-foundation-registration-retry
for rep in a b; do
    w=work/registration-retry-$rep
    export CARGO_TARGET_DIR="$PWD/$w/deps"
    cargo +1.95.0 build --release --locked --offline -j2 --manifest-path "$p/Cargo.toml"
    bash "$p/build.sh" "$w/out" "$CARGO_TARGET_DIR/release/deps"
    python3 -B "$p/verify.py" "$w/out"
    cargo +1.95.0 test --release --locked --offline -j2 --manifest-path "$p/Cargo.toml"
done
```

## Migration

The packet comes from [PR #11149](https://github.com/lalalune/hyperliquid-source/pull/11149)
at `7adac285933c50483f273e3400e0e67514ae64f7`, built there with edition 2024. Edition 2021 is the
verified profile and drops tail temporaries after locals. The old generator
then gives 889 bytes. Returning a bound result gives 917, and not holding the
RNG gives 915. Keeping the formatted name in a local and replacing
spaces in the tail releases the string before the RNG and reproduces all 912.
Both builds in the [current log](validation.txt) use edition 2021. The object bytes equal
the PR's. Registered as three first-party Foundation windows. No gate change.
