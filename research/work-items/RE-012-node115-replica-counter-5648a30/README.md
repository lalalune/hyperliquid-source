# RE-012 #3927 | Replica greeting readers and cleanup

Node-runtime. Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference c6aea93ba7 and the sibling [replay counter](../RE-012-node115-replay-counter-5647da0/).
Static comparison, MIT. Only the first two rows are new windows. No gate change.

## Evidence

All addresses are ELF virtual addresses. The [export](census.json) lists
each unique full FDE, caller, ordered destinations, source relocations,
raw differences and exception bytes. [Unlinked code](bodies.bin) follows table order.

| Role | Start..end | FDE | Raw equal | Equal outside fields | Fields | LSDA VA |
| --- | --- | --- | ---: | ---: | ---: | --- |
| State | 0x5648a30..0x5649054 | 0x1367248 | 1443/1572 | 1412/1412 | 40 | 0x3ba9ac |
| Live | 0x5649060..0x5649678 | 0x136729c | 1427/1560 | 1396/1396 | 41 | 0x3ba9f8 |
| Drop state | 0x562bc20..0x562bc82 | 0x13629b8 | 86/98 | 82/82 | 4 | 0x3b8554 |
| Drop live | 0x5638bd0..0x5638c76 | 0xf8a650 | 152/166 | 146/146 | 5 | absent |
| Drop pair | 0x5644040..0x56441aa | 0x1366d8c | 338/362 | 334/334 | 7 | 0x3ba5e4 |
| Drop side | 0x5624e60..0x5624f0b | 0xf891c0 | 164/171 | 163/163 | 2 | absent |
| Draining iterator | 0x51dda90..0x51dde3a | 0x132eb88 | 906/938 | 906/906 | 8 | 0x395ca0 |

The [replica caller](../RE-017-abci-greeting-115/) at 0x2ace996 passes
the 33-byte label at 0x917534, ReplicaCmd::compute_abci_greeting. At
0x2acebc4 the 36 bytes at 0x917555 identify ReplicaCmd::compute_no_abci_greeting.
The dispatch calls at 0x5648a77 and 0x56490a7 reach 0x4e47ca0 and
0x4e44fd0. Both readers retain a result while updating the timed counter.
The shared increment uses UTC, a nonnegative millisecond clamp, unsigned
division at owner+0xb58 and a strict comparison with +0xb60. Advancing
the bucket resets +0xb68 under observation before the saturating increment.
Equal and earlier buckets skip the reset. The increment at 0x5648ec6
or 0x56494fc preserves UINT64_MAX. The +0xb50 lock releases before
the 40-byte move at 0x5648eee or the 160-byte memcpy at 0x5649530.

The earlier probes exceeded both extents by six bytes. In [greeting.rs](greeting.rs)
the reader borrows the counter through a temporary guard for the increment.
On unwinding the destructor of the retained result and the outer slow
unlock share a panic handler. In the state LSDA the ranges beginning
at +0x5e5 and +0x60b go to +0x61e. The observer unlock at +0x5fa goes
to +0x618. Moving the lock inside an inlined function gives a third
panic_in_cleanup call, 1578 and 1566 bytes, and different landing pads.
Both controls use the same result layouts. This constrains generated
cleanup scopes without identifying the original source expression.

## Implementation and comparison

The same build follows the result drops at 0x564901d and 0x5649641.
The state cleanup decrements the strong count then handles an optional
allocation. The live cleanup tests the first word's sign and selects
among two vectors with 72-byte strides, a tail jump into pair cleanup at
0x5638c22 and a 0x1830-byte deallocation. The probe combines the
[outer layout](../RE-012-i3927-node-runtime-first-party-logic-wave7/)
and [two-sided layout](../RE-001-node115-foundation-l1pair-drop-variants/)
with 96-byte deque elements. Both pair arms call 0x51dda90 when draining
trees. The unwind arm calls 0x5624e60 to clean up the second side.

An 8-byte key and 4-byte value reproduce the six other bodies but fail
on 80 of 906 unmasked iterator bytes despite equal size. Node offsets
0x3fe and 0x400 in the target constrain the tree layout. Both 88+4 and
4+88 reproduce the iterator, including the two navigate.rs locations.
The comparison cannot decide key order or recover field names. The
iterator object has the same hash as the [earlier census](../RE-002-node115-wave20-sysroot-mono-census/).
All five supporting rows are already covered. No twin or helper is counted again.

Two Rust 1.95.0 builds agree on all seven symbol extents, code, relocations
and unwind exports. [Replay](census.py) requires the full artifact digest,
verifies direct calls, label references, literal bytes, GOT slots, observer
vtable and cross-body edges. Only four-byte PC32, PLT32 and GOTPCREL fields
with addend -4 qualify. Each displacement must reach its recorded target.
These target bindings are observed, without independent linker placement.
All 4,867 low-bit flips and 14 length changes fail. No body is raw equal.
The CIE link, start address and LSDA pointer depend on placement. All
call-site tables and CFI programs agree except for four trailing DW_CFA_nop
bytes on the iterator object. Both raw FDEs are retained.

## Reproduce

From the repository root with cached locked dependencies and fresh output
directories. [Build](build.sh) uses four codegen units, checked overflow,
opt-level 3 and ThinLTO with a no-op linker. [Offline log](offline.log)
contains comparisons, controls and the related static tests. No captured execution.

```sh
d=research/work-items/RE-012-node115-replica-counter-5648a30
CARGO_TARGET_DIR="$PWD/work/locks10" cargo +1.95.0 build --offline --locked --release --manifest-path research/work-items/RE-001-node115-foundation-occurrences/Cargo.toml -j4
CARGO_TARGET_DIR="$PWD/work/base10" CARGO_PROFILE_RELEASE_LTO=thin CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true cargo +1.95.0 build --offline --locked --release --manifest-path src/node115-base/Cargo.toml -j4 --lib
bash research/work-items/RE-012-node115-read-counter-5647da0/build.sh work/utc10
for x in a b inner_lock small swap; do
    opt=$x
    case "$x" in a|b) opt=standard;; esac
    bash "$d/build.sh" "work/greet4$x" work/locks10/release/deps work/base10/release/deps work/utc10/target/release/deps "$opt"
done
python3 -B "$d/census.py" --builds work/greet4a work/greet4b --inner work/greet4inner_lock --small work/greet4small --swap work/greet4swap
python3 -B "$d/census.py"
python3 -B -m unittest tests.test_abci_greeting_115
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Add --write to the two-build check to regenerate the binary and JSON.
The mode assertion models a potentially unwinding dispatcher. Its predicate,
the sample results, Arc payload, enum variants, nonzero width and map
types are hypotheses. Dispatcher internals, Arc slow drop at 0x5a8b8e0,
allocator and observer behavior, full CIE, data and integrated identity
remain open. Next compare the actual result writers under 0x4e47ca0
and 0x4e44fd0 with the layouts inferred from cleanup.
