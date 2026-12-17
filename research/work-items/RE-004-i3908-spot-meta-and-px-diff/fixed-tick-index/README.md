# RE-004 #3908 · How does the spot tick override lookup validate a hit?

Assets, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base b675dedb4e69b47878049dd16c8aa0cfc822a20f. Static observations
and independent MIT Rust value reconstruction. No gate requested.

## Reproduce

From repository root on Linux x86-64 with work/ present

```sh
cargo test --locked --offline -q --manifest-path src/node115-assets/Cargo.toml
python3 -B research/work-items/RE-004-i3908-spot-meta-and-px-diff/fixed-tick-index/replay.py
```

Versions in offline.log. The script uses the existing RE-014 instruction
interpreter for the fresh hash and writer, then an independent bit-mask
model of the probe. It builds the unchanged lockfile offline in release
mode and runs only the Rust probe compiled with rustc -O --edition=2024.
No captured execution. Input and output streams are hashed.

## Evidence

Change types: non-ui
Test results: tests.log covers 23 tests including injected invalid return.
Runtime logs: offline.log records 6,125/6,125 matching results across 125
hash inputs, five capacities, empty/singleton shortcuts, collisions,
deleted controls, wrapped groups, early empty, truncated controls,
non-power-of-two lengths, full-table misses and invalid indices at length
and usize::MAX. Each of four FDE digests rejects a single-byte change.
Proof of change: previously only a Boolean callback supplied membership.
src/node115-assets/src/meta/fixed_tick.rs now resolves it from slices,
reusing the existing MIT src/node115-u64-key-hash/lib.rs via meta.rs.

ELF VAs, .text file offset VA minus 4096. All four extents come from
.eh_frame. See offline.log for caller and probe bytes and direct calls.
The upstream 0x64e6a78 relocation is documented in ../metadata-ticks.
At 0x3d1a21d the count at +88 selects zero, direct +8 key comparison
or two calls. The multi-row path passes +128/+136 and the base token
to 0x47172c0 (eight-byte write via 0x45927a0). At 0x3d1a266 the
+72 subobject, returned hash and token reference enter 0x3ed2180.
The probe broadcasts the upper seven bits, compares 16 bytes starting
at hash & mask and clears low set bits in order. Each candidate reads
ctrl - 8*(bucket+1), checks the entry index, then compares +8 in a
24-byte row. Only after all candidates fail does 0xff terminate.
Successive strides increase by 16. The caller rechecks a returned hit
against the saved count before returning 1000. Miss returns zero.

## Limits

Names and typed slices are inferred. Native bounds failures become errors.
The slice guard for invalid shapes and the one-cycle miss limit are safety
choices. Native arithmetic traps and malformed pointer behavior are outside
scope. No native allocation, ABI, whole-function byte equivalence, two-build
identity, normalization, panic target closure or new window claimed.
Next connect fallible membership to the two spot price adjustment callers.
