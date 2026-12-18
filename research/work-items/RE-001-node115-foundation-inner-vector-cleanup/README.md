# RE-001 #3906 · Vector cleanup inside 40- and 48-byte rows

Foundation, rust-alloc, node #115 Linux x86-64
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference cd19f721ed. Which inner record widths and cleanup calls
account for two outer Vec drops seen in the JSON map visitors?

## Evidence

Original ELF virtual addresses with exclusive FDE ends.
[0x3da42d0, 0x3da448d) has three direct call sites in the lane,
including 0x3743d4d in the delayed-action visitor. [0x3da4ed0,
0x3da507d) has five including 0x375d3c6 in the mempool visitor.
[census.json](census.json) records each parent and site in the 422
FDEs starting in [0x372eed0, 0x377cfe0). Outside callers are open.

Both skip a zero outer count. The first indexes 40-byte rows,
loads the inner pointer at +24 and length at +32, advances the
pointer by 16 and calls 0x3d8e910 at +0x80. The loop advances by
328. When capacity at row +16 is nonzero, the size argument is
capacity times 328. The second indexes 48-byte rows, loads the
pointer at +32 and length at +40, and calls 0x3d85960 at +0x70
with the same 16-byte offset. Both its step and the capacity scale
are 352. Both functions use 0x64df4a0 for the sized release.

Per function, four call sites select the same element destructor
across the normal and exceptional paths. The final RawVec drops
0x43c7ce0 and 0x43c7d00 independently select the same slot and
the respective scales. Both 28-byte compiled helpers match outside
one GOTPCREL operand. They already have deps-wave registrations
and receive no new credit.

## Implementation and comparison

The MIT harness adapts RE-001-node115-foundation-vec-drop-variants.
Each element model has two prefix words and a payload with a
non-inlined, potentially unwinding destructor. The test panic in
that destructor serves only to preserve the unwind edge. It has
no inferred counterpart in the target. We compare the enclosing
standard-library Vec functions. The earlier visitor builds yielded
427 and 413 bytes respectively. The local drop probes reproduce
direct element calls instead of hoisting an indirect call.

Two clean builds yield two distinct complete STT_FUNC bodies.
Zero raw-equal bodies. 402/445 and 386/429 raw bytes agree,
401/401 and 385/385 outside eleven four-byte PLT32 or GOTPCREL
fields per function, all with addend -4. [offline.log](offline.log)
records both runs. CFI and both 40-byte LSDAs agree, accounting
for CIE personality, CIE reference, PC and LSDA address. Replay
rejects a shifted start, an opcode change and a change in each
displacement. Substituting the other valid element destructor or
the other RawVec drop passes masking and fails binding.

## Reproduce

Use fresh paths at the repository root. Linux x86-64, rustc 1.95.0,
LLVM 22.1.2, Python 3.12 with assertions, Capstone 5, pyelftools
and GNU c++filt. Locked offline release with ThinLTO, overflow
checks, 16 codegen units and v0 names. Static analysis only.

```sh
p=research/work-items/RE-001-node115-foundation-inner-vector-cleanup
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
for i in 1 2; do bash "$p/build.sh" "work/inner28-$i"; done
python3 -B "$p/compare.py" work/inner28-{1,2} >work/inner-repeat28.log
cmp "$p/offline.log" work/inner-repeat28.log
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
python3 tools/byte_window_overlaps.py
```

Initial capture used compare.py --write. Register through census.py
--register and regenerate with make catalogue.

## Remaining gaps

The element probes are 49 bytes each versus 4,365 and 748 in
the target. Their semantics, payload types, allocator and panic
bodies, vtables, other data and final linkage remain open. Next
compare the switch at 0x3d8e910 with an action enum destructor.
No gate change.
