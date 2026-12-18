# RE-009 #3923 · Parallel filtered row collector

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 0c6e1315a4ef5daa1a3690e1bae905d146277a19 with the
[filtered-map constructor](../RE-009-abci-filtered-map/README.md).
Which operation produces its input vector? The allocation to abci
follows the [inventory](../RE-009-node115-abci-mapped-inventory/inventory.tsv)
and row-list caller chain. This is a Rayon dependency.

## Evidence

ELF virtual addresses, ends exclusive. [census.json](census.json)
retains call bytes, FDE coordinates, original comparisons, relocation
records, frame rules and controls. At 0x50fccd1 the caller enters
0x4da8f20. Its call at 0x4da8f43 reaches 0x5b34100..0x5b34412.
The collector copies 24 input bytes and calls the producer/consumer
bridge 0x5b399f0 at 0x5b341b1. That bridge calls the shared projection
0x4d53a50 at 0x5b39b12. Its serial loop reads a 20-byte key at
+128 and advances 152 bytes per input. It can skip the output copy.

In the collector, the loop at +0xd0 stops on count exhaustion or
a null head. Adding a node's length at +0x10 branches on carry
to a panic referencing core/src/iter/traits/accum.rs at 204:1.
Zero total skips the initial reservation. The loop at +0x150
unlinks a 40-byte list node, clears the successor's previous pointer
when present and releases the node. A vector whose capacity negation
overflows ends iteration. For a live buffer the copy at +0x1f5 uses
136 times length. Zero length skips the copy. Capacity controls
deallocation. Reservation uses alignment 8 and stride 136.

## Implementation and comparison

[collect.rs](collect.rs) applies Rayon filter_map over IndexMap and
passes Vec::from_par_iter through a separate generic caller. The list
and push exports supply additional users of the same owned layout.
They have no separate credit. The projection function, address label
and inner fields are hypotheses. These bytes alone cannot distinguish
an IndexMap from its borrowed map slice. A plain tuple slice followed
by a projection also yields 786 bytes but exchanges r10 and r11 in
two address calculations and the corresponding pushes. Byte offsets
0x74, 0x79, 0xac and 0xae fail outside the fields. A 144-byte output
row produces 787 bytes and fails.

Two builds give the same [unplaced object body](bodies.bin) and records.
Only one equal-length FDE qualifies. The whole STT_FUNC agrees in
723/786 raw bytes and 710/710 outside 19 four-byte PC32, PLT32 and
GOTPCREL operands with addend -4. Replaying the target addresses checks
placement only. CFI and LSDA agree after mapping rust_eh_personality to
0x5cad7b0. All 786 single-bit changes fail placement. The replacement
bridge 0x5b355d0 survives masking and fails placement.

The reserve helper 0x5963a10, list destructor 0x567a320 and vector
cleanup 0x5b0fdd0 qualify independently in this build. The registry,
addition panic and cleanup panic bodies also qualify outside their
own fields. No additional helper is registered. The allocator and
imported memcpy and unwind functions remain external. The 17-byte
TLS accessor differs. The recursive bridge is 678 bytes here versus
1269 at 0x5b399f0. Next test sharing the vector growth specialization
with the map crate while inlining the serial fold. No application
callback, vtable, whole-ELF or gate claim.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12 and the
repository dependencies. The [verifier](verify.py) uses the locked
offline build in [row-lists](../RE-009-abci-row-lists/README.md)
for IndexMap 2.7.1, Rayon 1.10.0 and tikv-jemallocator. It compiles
collect.rs as run.rs with rustc 1.95.0, LLVM 22.1.2, edition 2024,
opt-level 3, overflow checks, PIE, three codegen units, ThinLTO,
inline threshold 300, staticlib and saved objects. Nothing from the
target or probe is executed. See [offline.log](offline.log).

```sh
d=research/work-items/RE-009-abci-filtered-collect
rustfmt +1.95.0 --edition 2024 --check "$d/collect.rs"
taskset -c 0-3 python3 -Bu "$d/verify.py" >work/filter25fresh.log
cmp work/filter25fresh.log "$d/offline.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

To register on a base without the window, use `bash "$d/register.sh"`
and `make catalogue`.
