# RE-012 #3927 | Replay result and timed read counter at 0x5647da0

Node-runtime, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 3dcd92693b. MIT. Static object comparison. Three reader windows are proposed for
registration. No gate change.

## Evidence

The [partial UTC comparison](../RE-012-node115-read-counter-5647da0/README.md)
gives the instruction listing, caller scan and earlier 159-byte interval.
The [new probe](read.rs) covers the complete FDE including the two locks,
conditional observation and unwind paths. Addresses below are ELF VAs.
The [object bytes](bodies.bin) follow table order. Two unequal probes follow the table bodies. The [records](census.json)
give every displacement, symbol, destination, hash, FDE and LSDA.

| Function | Start..end | FDE | Raw equal | Outside fields | Fields | LSDA |
| --- | --- | --- | ---: | ---: | ---: | --- |
| Reader | 0x5647da0..0x56483fe | 0x13671a0 | 1494/1630 | 1462/1462 | 42 | 68 B at 0x3ba924 |
| State publisher | 0x5648400..0x5648a26 | 0x13671f4 | 1448/1574 | 1418/1418 | 39 | 68 B at 0x3ba968 |
| Chain | 0x5649df0..0x564a40d | 0x1367344 | 1423/1565 | 1389/1389 | 44 | 68 B at 0x3baae8 |
| Output cleanup | 0x562a660..0x562a690 | 0xf89bc4 | 42/48 | 40/40 | 2 | absent |
| Observer entry | 0x51eaff0..0x51eb18b | 0x132fd08 | 370/411 | 367/367 | 11 | 24 B at 0x396100 |
| Once shim | 0x56202f0..0x562033b | 0xf8895c | 66/75 | 63/63 | 3 | absent |
| Once closure | 0x56139b0..0x56139fb | 0xf877e8 | 66/75 | 63/63 | 3 | absent |

The replay call at 0x5a6d8fc enters with a result pointer plus context,
two arguments and a slice. The reader passes mode 1 and the five-word
capture to [0x4e45700](../RE-012-i3911-net-utils-maybe-block-in-place-wave2/README.md)
at 0x5647df1. Only after it returns does the reader take the byte lock
at +0xb50 and call UTC via 0x64e0990. The positive millisecond clamp,
divide by +0xb58 and strict unsigned comparison at +0xb60 select the
reset path. Equality and rollback skip the reset.

At 0x5647f04 and 0x5647f19 the code loads the 31-byte name
`slow_abci_engine_read_increment` at 0x92a7f5 and two binary64 values
(0.01, 0.05) at 0x453530. Only the zero store at +0xb68 falls between
the two calls to 0x5c842e0. The reader then measures the difference at
0x5c84210 and locks the observer map behind slot 0x64e0168. The call
at 0x56481f8 reaches the 608-byte-stride entry helper. At 0x5648212
slot 0x64e1010 resolves to 0x1547530 with count 1. The target location
at 0x64aa860 is base/src/bucket_guard.rs:118:21. The probe's site is
reader/timed.rs:40:22. Replay checks each explicitly. The lazy force
vtable at 0x64aa6d8 has prefix (0,8,8) and two pointers at +24 and
+32 to the separately compared shim and closure.

The observer lock releases before the saturating increment at 0x564822f.
A successful reset therefore leaves one. The outer unlock precedes
the 88-byte copy at 0x564825e. Both cleanup calls (0x5648395 and
0x56483c7) pass rsp+0xc0 to 0x562a660. It tests words at offsets 0 and
24 and releases nonempty allocations using pointers at 8 and 32 through
slot 0x64df4a0. Two byte vectors plus five opaque words fit this evidence.
The concrete fields, argument types and NonZeroU64 are inferences.

## Other readers with the same increment

[Related probes](related.rs) share the same update function. The node
[publication path](../RE-012-node115-visor-state-read/README.md) calls
0x5648400 from 0x5a396c4. At 0x5648447 the dispatcher is 0x4e47060.
After unlocking, four 16-byte moves copy the result from rsp+0xc8.
A plain array let LLVM write directly into the destination, giving
1,516 bytes. An empty Drop on the layout model preserves the temporary.
There is no claim of a destructor in the target.

The [driver](../RE-008-slow-abci-runner-poll-115/README.md) at
0x5a6cbfc uses slot 0x64ebca0 to reach 0x5649df0. This read passes
the five bytes `chain` at 0x92a7be and calls 0x4e462b0 at 0x5649e37.
The observer path reloads a single byte at 0x564a2a0. A u32 probe gave
1,561 bytes with a different stack layout. Returning u8 reproduces
the spill and reload. The [dispatch models](../RE-012-i3911-rwlock-maybe-block-in-place/README.md)
use independent return stand-ins. These comparisons constrain the reader
side of those calls only.

The two [gossip producer](../RE-012-node115-gossip-snapshot/README.md)
probes remain unequal. At 0x5648a30 the object has 1,578 vs 1,572 bytes.
At 0x5649060 it has 1,566 vs 1,560. Both emit an additional indirect call
on cleanup. Their Arc and vector fields are layout hypotheses only.
The exports include these object bytes, fields, target hashes and extent
failures. Neither contributes a window.

## Implementation and comparison

The [build](build.sh) reuses the MIT
[bucket observer](../RE-001-node115-foundation-bucket-run/README.md),
the repository's timed.rs with run inlined and the locked UTC dependency.
It uses the base crate's own lock because the older map-helpers manifest
required a lock update. Rust 1.95.0, opt-level 3, checked overflow, 16
codegen units, hidden probe visibility and ThinLTO produce saved objects.
The linker is true. No integrated executable or captured execution.

[Replay](census.py) checks two builds and rejects 5,378 individual low-bit
flips and fourteen size changes. The seven matched STT_FUNC extents match unique FDE
ranges. Only four-byte PC32, PLT32 or GOTPCREL fields with addend -4 are
excluded from raw code comparison in the qualified count. Each displacement
must resolve to the recorded address. These addresses are observations from
the target. Checks include relative slots, memcpy and memcmp names,
literal bytes, locations and vtable entries. No source function is raw
equal. The update and wrap entries share one section and symbol extent.
The four supporting bodies receive no additional windows.

The dispatcher is a stand-in. Its mode assertion models a possible unwind
and claims no particular target predicate. Removing it preserves reader
code bytes but loses the no-landing-pad range [0,0x70) from the call-site
table, reducing the LSDA to 64 bytes. Moving update directly into read
with an explicit guard drop gives 1,645 bytes. The accepted build matches
the full LSDAs and FDE instructions. CIE backlink, initial PC and LSDA
pointer vary with placement. Replay checks the target personality slot
0x64efa28. Full CIE, linked symbols, map contents, allocator behavior,
dispatch, observer internals and whole-component identity remain open.

## Reproduce

From the repository root with empty output directories and locked crates
cached. See [offline output](offline.log). Add --write to the two-build
comparison to regenerate the exports.

```sh
p=research/work-items/RE-012-node115-replay-counter-5647da0
CARGO_TARGET_DIR="$PWD/work/locks10" cargo +1.95.0 build --offline --locked --release --manifest-path research/work-items/RE-001-node115-foundation-occurrences/Cargo.toml -j4
CARGO_TARGET_DIR="$PWD/work/base10" CARGO_PROFILE_RELEASE_LTO=thin CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true cargo +1.95.0 build --offline --locked --release --manifest-path src/node115-base/Cargo.toml -j4 --lib
bash research/work-items/RE-012-node115-read-counter-5647da0/build.sh work/utc10
for x in alpha beta direct nothrow; do
    bash "$p/build.sh" "work/all10$x" work/locks10/release/deps work/base10/release/deps work/utc10/target/release/deps "$x"
done
python3 -B "$p/census.py" --builds work/all10alpha work/all10beta --control work/all10direct --nothrow work/all10nothrow
python3 -B "$p/census.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Next trace how worker scope 0x4f2a840 populates the 88-byte result and
whether the two inferred allocations can be typed from its writers.
