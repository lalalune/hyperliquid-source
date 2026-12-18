# RE-001 #3929 Consensus replay input projection and output flush

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Repository reference 7e579f4337d4c8de91003d1e45e30d9a578f35cd.
ELF virtual addresses with exclusive ends. Static analysis only.

## Evidence

[The consensus owner inventory](../RE-008-node115-consensus-owned-inventory/inventory.tsv)
includes 0x2af77f0..0x2af8bd3 with state.rs and timer.rs Locations.
[The scope replay](../RE-001-node115-error-object-tables/README.md)
finds that this is the sole resolved incoming caller of both functions
below. Each passes a distinct consensus label, a false mode and a
record reference to one of the [transport specializations](../RE-012-node115-transport-encode-and-diag-twins/README.md).
These are the only observed callers of the [rotating writer](../RE-001-node115-liner-inputs/README.md).
Count the two wrappers once in consensus. Keep both encoders in
transport and the rotating writer in foundation.

| Caller PC | Slot | Wrapper FDE | Description VA | Encoder | Two-pass child |
|---|---|---|---|---|---|
| 0x2af8443 | 0x64e7510 | 0x54283f0..0x54284a3 | 0x9255b2 | 0x5861b30 | 0x4e45e70 |
| 0x2af808c | 0x64e7500 | 0x54284b0..0x5428670 | 0x9255c9 | 0x5861cb0 | 0x4e452c0 |

Both borrow the resulting vector at slot 0x64e0fa8, then release
nonzero capacity via 0x64df4a0 on return and unwind. Only output
checks the writer's +72 niche and explicitly flushes through 0x14c3950
and 0x1533e80. It discards an error through 0x14c4d00.

The two input dispatches at 0x54284ec and 0x542850f load signed
offsets from 0x923e80 and 0x923ea4. For each, a nonnegative leading
word selects the payload arm. A negative word selects an index by
clearing its high bit. The inner word is at +8. These are the observed
projection tags at the join 0x54285f5.

| Outer index | Inner index | Projected tag | Transfer |
|---|---|---|---|
| 0 | 0 | 0 | Word from +16 |
| 0 | 1 | 1 | Address of +16 |
| 0 | 2 | 2 | 40 bytes from +32 then 16 bytes from +16 |
| 0 | 3 | 3 | 40 bytes from +16 |
| 1 | — | 4 | Base address |
| 2 through 5 | — | 5 through 8 | Tag only |
| 6 and 7 | — | 9 and 10 | Word from +40 and address of +8 |
| 8 | — | 11 | Scalar from +8 through XMM0 |

The [Rust model](replay.rs) uses Vec capacity niches for both enums.
Changing the outer Batch variant to just a Vec lets the nested variant
supply the niche instead, moving the inner dispatch to +0 and breaking
the projection. Payload widths not read by the functions, names, time
units, variant meanings and output record type remain hypotheses.

## Implementation and comparison

[build.sh](build.sh) extends the MIT liner probe with a compilation-only
module using the same RE-012 lock, vendored dependencies, release
defaults, ThinLTO, overflow checks and save-temps. The two private
encoder functions are ABI fixtures. They return description bytes and
do not implement the wire codec. Neither matches its 383-byte callee.
[census.py](census.py) independently checks each callee against the
previous transport source object outside 18 fields, including the
distinct +48 calls. This leaves encoder semantics and helper identity
open. The same build reproduces the full 486-byte downstream
0x1546380 comparison and checks the compiler symbol on both calls.

| Wrapper | Raw equal | Fixed equal | Fields | Control extent |
|---|---:|---:|---:|---:|
| Output | 145/179 | 143/143 | 9 | 180 |
| Input | 418/448 | 416/416 | 8 | 449 |

Two fresh builds agree. [bodies.bin](bodies.bin) holds unplaced compiler
symbols in table order. [census.json](census.json) records source hashes,
target bytes, negative build bytes, destinations, table entries, FDEs
and both 20-byte exception tables. Only 4-byte compiler PC32, PLT32
and GOTPCREL fields are excluded. The second table reference has
addend +32, all others -4. Check each destination and RELATIVE slot,
both literal lengths and contents, and all 13 PC32 table entries using
the source addend minus the entry offset within that table. Fixed CFI
agrees outside CIE, PC and LSDA pointers. PC and LSDA pointers decode
to the expected addresses. Inlining the retention function changes both
encoder calls to GOT form. Reject these longer bodies, one mutation per
target byte, both length changes and every mutated table word.

## Reproduce

Linux x86-64, Python 3.12.3, pyelftools 0.33, Capstone 5.0.7, Rust
and Cargo 1.95.0. From the repository root with cached dependencies.

```sh
d=research/work-items/RE-001-node115-consensus-replay-writers
mkdir -p work
python3 -B "$d/census.py" > work/replay-writers.log
diff -u "$d/offline.log" work/replay-writers.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

No captured program or probe runs. No gate requested. CIE, personality,
allocator, data layout outside accessed fields and final linkage remain
open. Next follow the projected enum into 0x4e452c0 to distinguish
pointer and slice payload interpretations.
