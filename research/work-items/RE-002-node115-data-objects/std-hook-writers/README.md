# RE-002 #11363 · Panic output writer dispatch

Foundation, rust-std. Static Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base cebc087cb382c22b1d6f0eacf43e98f1babdf0ca.

## Evidence

Change types: non-ui

Proof of change: The catalogue covers both 80-byte tables under
node115-vaults-relro-64c3888 and node115-vaults-relro-64c38d8. Their
file bytes alone cannot identify their methods. The std-default-hook
packet established their use at ELF VA 0x5c9b0d2 and 0x5c9b121.
This probe links both tables and all 15 destinations simultaneously.
Propose the 15 consecutive 24-byte .rela.dyn records in
[0xfbd90,0xfbef8), 360 bytes. No duplicate credit for table contents.

| Table VA | Inferred writer | Size / alignment | Slots with relocations | write_fmt |
|---|---|---|---|---|
|0x64c3888|Unix stderr|0 / 1|+24 through +72|0x5cad560|
|0x64c38d8|Vec of u8|24 / 8|+0 and +24 through +72|0x5caca20|

Runtime logs: records.json pairs each compiler R_X86_64_64 reference
with a linker-produced RELATIVE record. Decode linked.hex at windows'
byte offsets. The closure saves RDX into R15 at 0x5c8117b (49 89 d7).
Loads at 0x5c81200 and 0x5c81237 (49 8b 47 48) supply calls through
RAX at 0x5c81227 and 0x5c8125e. At 0x5c81289 the instruction
41 ff 57 48 calls through the same +72 slot directly.

## Reproduce

From root use Python 3.12.3, GNU binutils 2.42, rustc 1.95.0
(59807616e), bundled rust-lld, libgcc_s and the same release inputs
as std-default-hook. Preserve the original std and allocator licenses.

```sh
make fde-index
p=research/work-items/RE-002-node115-data-objects/std-hook-writers
python3 "$p/replay.py" work/target/assets-fees-book-jem/release/deps >work/writers115.json
cmp work/writers115.json "$p/records.json"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d --start-address=0x5c8116c --stop-address=0x5c812cf artifacts/node/115/hl-node
```

## Implementation and comparison

Test results: Two independent builds agree. The probe uses
chrono-writer-relocations glue.rs with ThinLTO, opt 3, 16 CGUs,
PIE and overflow checks. The std-default-hook linker permits unresolved
symbols and disables relaxation. Trial GOT starts at 0x64d0000.
All 15 complete method and drop FDEs (2064 bytes) match outside the
four-byte PC32, PLT32 and GOTPCREL fields (1860 bytes checked).
Four match raw, eleven only after masking, zero unmatched. The separate
355-byte closure remains normalized only, also excluding GOTTPOFF.

The two 148-byte write_fmt bodies each differ at nine trial bytes.
Their respective adapter addresses are 0x64c2ec0 and 0x64c2e30.
Both name the same 86-byte message at 0x948e5d, already catalogued
and verified here. Rebase the GOT per shared slot, retaining only
the four-byte linker fields at +0x2e, +0x56 and +0x90. Both bodies
then match without masks. This places the operands conditionally
and leaves the referenced GOT destinations unproved by this test.

## Results and limitations

All 30 record endpoint mutations differ. Exchanging the two write_fmt
placements in a separate link leaves both tables byte-identical but
changes both +72 relocation addends. Target placement comes from the
observed layout. The compiler supplies method references and lld emits
the records independently of the target bytes. This does not establish
unique method identity from identical bodies or reproduce global order.
No gate requested. Next compare the adapter tables and their relocation
destinations at 0x64c2ec0 and 0x64c2e30.
