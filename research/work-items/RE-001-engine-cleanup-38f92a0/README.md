# RE-001 #3906 | Which resources does the 0x420-byte engine value release?

Foundation allocation, rust-core dependency. Linux x86-64 node #115 only,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `9f757598e451611aa7126ef988a698cb2985461c`. The
[owner inventory](../RE-001-node115-foundation-owner-evidence/functions.tsv)
only identified an alloc location. This packet compares one complete drop
function. The value is used by ABCI. No engine implementation credit or gate change.

## Evidence

ELF VAs, half-open FDEs. The [fill](../RE-008-engine-tag-counter-115/README.md)
at [0x38c6590,0x38c66ec) is referenced by slot 0x64e80e8. Its three copy
sizes are 0x420. It initializes a local qword to 2 and compares the input dword
with 2. On the unequal path it calls 0x38f92a0 at 0x38c65e1 on the local.
The unwind call at 0x38c66d9 passes the copy. [census.json](census.json)
retains the fill, call encodings, full target, FDE, CFI, LSDA and operand records.

* [0x38f92a0,0x38f96ab) returns at +0x1e for dword 2. Otherwise the
  qword at +0x3e0 selects the first map. Negation overflows only for
  0x8000000000000000. That path checks +0x3e8 for null, uses height
  and count at +0x3f0 and +0x3f8, follows child pointers at node +0x1c8
  and parent at +0x160, and releases 456 or 552 bytes. The other
  path skips a zero capacity and otherwise frees 40 times the capacity.
  The panic Location at 0x646ebc0 matches the compiler's complete
  alloc/src/collections/btree/navigate.rs path and line 600 column 48.
* At 0x38f95fb cleanup continues with +0x400 via 0x38eaae0, then +0x280
  and +0x330 via 0x38f9130, then +0x20 via a tail jump to 0x38f9e50.
  Landing pads call the remaining writers and observer before resuming
  unwind. The observer itself tests two optional writer slots at relative
  +0x98 and +0x148. These four writer positions are distinct.
* The ordered resources fit two L1Maps, two 176-byte writers and a
  608-byte observer. This is a layout inference. The two-state header,
  state niche, inert words, key/value types and writer internals in
  [engine.rs](engine.rs) are representatives. No claim that the original
  type was Option or that the non-2 path runs in a live engine.

## Implementation and comparison

[build.sh](build.sh) compiles the repository's L1Map and an independent
aggregate with rustc 1.95.0, two codegen units and ThinLTO. The existing
rsc4_mapdrop_e standalone users let the compiler share the second map drop
with the corresponding Result layout. The only change in the negative build
is omitting those users. That keeps the extent and relocation offsets but
reverses two moves at +0x83 and +0x233, leaving 14 unequal unmasked bytes.
No instruction reordering is normalized. [offline.log](offline.log) records
the build inputs and both outcomes.

One STT_FUNC, one FDE, 975/1035 raw bytes equal, 971/971 outside 16 actual
four-byte object relocations. One qualified window, zero raw-equal bodies.
The checker validates relocation types, addends, target destinations,
allocator and panic GOT bindings, unwind import, Location data, FDE instructions
(excluding CIE delta, initial PC and LSDA address) and the LSDA bytes.
A one-bit change at each byte, a one-byte shift, truncation and extension
must each fail, including changes inside address fields.

The second map (873/897 raw) and observer (156/188 raw) match outside
their own relocations with the expected destinations. Neither is counted
again. The writer is 253 versus 360 bytes. Its flush is an unresolved
Rust declaration in this compile-only model. Separate target comparisons
exist under node115-rsc-38eaae0, node115-observer-cleanup-38f9e50 and
node115-fp-rejection-task-38f9130. No vtable operand occurs in this body.
Transitive helpers, actual allocator linkage, personality implementation,
source types, linker placement and whole ELF identity remain open.
Next test whether the daily liner release model reproduces 0x38f9130
in the same build while preserving the two map drops.

## Reproduce

From the repository root on Linux x86-64 with fresh output directories.
Static only, no captured execution. The driver uses a no-op linker.
No Cargo graph or network access is needed for this comparison.

```bash
p=research/work-items/RE-001-engine-cleanup-38f92a0
bash "$p/build.sh" i22a
bash "$p/build.sh" i22b
mkdir -p work/i22/neg
sed '/ext::run_all(1);/d' "$p/engine.rs" >work/i22/neg/engine.rs
cp "$p"/{driver.rs,build.sh} work/i22/neg
bash work/i22/neg/build.sh i22negative
python3 -B "$p/census.py" work/i22a work/i22b --control work/i22negative
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

For initial generation add `--write` to the Python command, then
`python3 -B "$p/register.py"` and `make catalogue`. Registration uses
register_census_delta and places just this entry in dep-rust-core-02.
