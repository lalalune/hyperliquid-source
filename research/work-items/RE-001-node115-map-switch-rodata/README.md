# RE-001 #3929 · Map, set and HIP-3 dispatch inputs

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation lane, source revision 99ca2fd252. Which switch tables can
be linked from the original compiler inputs of registered consumers?

## Evidence

[Records](records.json) give ELF VAs (also file offsets in .rodata),
full section lengths, owners, compiler hashes, symbols and LEAs as
instruction offset, subtable offset and instruction hex. [Linked
bytes](linked.bin) follow ascending VA order. The [SeqMap
workspace](../RE-001-node115-foundation-seqmap-json-visitors/harness/)
supplies 41 complete sections covering 42,768 bytes. The [DEX
workspace](../RE-007-node115-dex-registry-identity-batch-9/harness/)
adds six covering 11,568 bytes. Allocation follows the registered code.
Foundation accounts for 38,896 bytes including 30,980 vendored and 140
rust-core bytes. Bridge accounts for 3,872 bytes.

* The MessagePack reader at 0x19e9950 loads four bases in the 1,944
  bytes at 0x50f0bc. The first words at offsets 0, 900, 972 and 1872
  land at 0x19e99f5, 0x19e9a32, 0x19e9c46 and 0x19e9cbe. Every one of
  the 486 words differs at its sibling 0x8b6440 via 0x4b02750.
* The reader at 0x19c7de0 uses 0x505d4c and three interior bases.
  Two LEAs select +1872 before the last LEA selects +972. The same
  pattern holds at 0x90bb4c via 0x4c1a1e0.
* The MainOrHip3 visitor at 0x1a568d0 references 0x533da4, 0x534128,
  0x534170, 0x534520 and 0x5344f4 in instruction order. The last five
  entries use 0x534520. Its first word `c5 2a 52 01` reaches 0x1a56fe5.
  The corresponding word `61 b2 11 04` at 0x83bcc8 + 1916 reaches
  0x49576a5. Hip3StarState and Hip3Schema give two more pairs at
  0x4db684 / 0x83ad98 and 0x56282c / 0x858594.

## Implementation and controls

The [replay](replay.py) requires the complete unlinked code hash at
all 47 sites. Five currently use partially linked code from
[rmp-inner-fields](../RE-002-node115-rmp-inner-fields/previous.json).
For those consumers it checks the original binary slices saved by the
preceding censuses. The other 42 use their current registry inputs.
This distinguishes known compiler bodies from similar readers with a
different input hash.

[Placement](../RE-001-node115-rust-switch-rodata/replay.py) requires a
complete symbol and FDE match outside four-byte compiler relocations
(types 2, 4, 9, 41 and 42). Unlinked fields must be zero. Each PC32 LEA
to the input must imply the same aligned section VA. Every zero cell
must have its own local PC32 relocation. Compute its value from the code
VA plus symbol offset plus addend minus cell VA. Capstone and GNU objdump
check every destination from the corresponding subtable base. No data
masks. Reject shifts by ±4 and flip a bit in the first, middle and last
byte of each section separately. Exclude all overlapping registrations.

The 24 code hashes give 23 additional placements. At each, the code VA
shift minus the table VA shift predicts every signed word difference.
All 6,785 cells in these placements reject the first instance's bytes.
Using only the first base misdirects 4,522 cells in the full set. See
[offline output](offline.log) for instruction and comparison counts.

The existing [registration routine](../RE-001-node115-decoder-switch-rodata/tables.py)
hardcoded the decoder shard filenames and would overwrite the earlier
535 records when used with a different packet. Its optional family
argument now selects separate map-switch IDs and owner shards. Replaying
the original registration and GNU checks with the default retained
the same records, bytes and output.

## Reproduce

Linux x86-64, Python 3.12.3, Capstone 5.0.7, GNU binutils 2.42,
rustc 1.95.0 (59807616e, LLVM 22.1.2). Run from the repository root
with fresh output directories. The [build](build.sh) uses locked
vendored dependencies, ThinLTO, overflow checks, 16 codegen units for
SeqMap and the DEX harness's import limit of 70. The target link is
skipped. No captured or harness executable runs.

```sh
p=research/work-items/RE-001-node115-map-switch-rodata
for out in work/map-first work/map-second; do
    bash "$p/build.sh" "$out"
    python3 -B "$p/replay.py" "$out" > "$out/replay"
    cmp "$p/offline.log" "$out/replay"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_node115_data_windows tests.test_registry_loss tests.test_byte_window_overlaps
make verify catalogue-check
```

Initial registration used `--discover --register` followed by
`make catalogue`. Default replay uses the recorded consumer set.

## Limits

The comparison establishes 54,336 bytes across disjoint input sections
at the observed layout. Type names follow the harnesses and remain
inferences. No new code credit or gate change. Other calls, descriptors,
unwind, original linker layout and whole-ELF identity remain open.
Next check remaining map and validator-set readers under other CGU profiles.
