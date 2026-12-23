# RE-002 #3929 · Linked Expected tables for maps, arrays and scalar readers

RR04, foundation allocation, vendored-crates dependency. Static Linux
x86-64 node #115 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 94c21dc5ae. Addresses are ELF VAs with exclusive ends.

## Question and observations

Which tables survive linking, and can their users be identified from a
second linked executable? The [earlier MessagePack comparison](../RE-002-i3929-elf-map-visitors/)
used relocatable objects for a subset of SmallMap. This scan uses
all aligned 32-byte candidates in .data.rel.ro with the single
RELATIVE at +24 pointing to a 25-byte FDE. It requires exact header
bytes, formatter instructions, length and diagnostic text for one
of 18 compiled serde_core Expected methods.

| Family | Example | Tables | Historical zero | LEAs |
|---|---|---:|---:|---:|
| SmallMap diagnostic | 0x63fbd20 | 481 | 353 | 4,852 |
| Arrays of 2, 3, 4 or 32 | 0x641ccc8 | 125 | 23 | 884 |
| Map | 0x63fc708 | 17 | 10 | 129 |
| Tuple of 3 | 0x641edf0 | 6 | 3 | 42 |
| Eight numeric types, string, bool, unit | 0x63f84c8 | 132 | 20 | 1,278 |

All 761 tables pass raw comparison on 24,352 file bytes, including
6,088 zero-filled pointer bytes. The other 18,264 bytes are null
drop, size zero and alignment one. Every compiler method slot has
R_X86_64_64 to a named function, zero addend and the corresponding
dynamic relocation. Every target slot has R_X86_64_RELATIVE with
an observed method addend. The [historical partition](../RE-002-node115-data-objects/)
has zero compared bytes on 409 of these objects (13,088 bytes).
That figure includes earlier evidence and cannot be added to it.

The 70 distinct target formatters match 1,479/1,750 raw bytes and
1,470/1,470 outside the PC32 at +14. Placing that field at the
observed diagnostic address reproduces all 1,750. For example the
probe table 0x77060 points to 0x3b350 for the SmallMap visitor.
0x63fbd20 points to 0x15009e0 with the same 29-byte diagnostic.
Using the serde_core dependency allocation for this shared adapter
keeps private generic types and first-party credit out of the claim.

## Callers and helper edges

Linear decoding from FDE starts finds 7,185 RIP-relative LEAs in
6,191 FDEs. A paired caller must have a compiler PC32 to the
corresponding table at the same LEA offset and match the full FDE
outside retained static text relocations. The 76 selected templates
cover 4,303 distinct FDEs, 450,698/526,805 bytes raw and
440,665/440,665 outside 21,535 four-byte fields. All 4,303 frame
comparisons are equal under unwind_compare_115. For 31 bodies two
candidates work with the same field map and table. The first in
compiler relocation address order is recorded once.

These callers reach 497 tables. 4,097 reach 479 SmallMap tables,
119 reach seven map tables, 41 reach four string tables, 31 reach
three unit tables, 13 reach three boolean tables and two reach one
f64 table. 0x63fbd20 and 0x64b1e10 lack this MessagePack pairing,
consistent with the [Value readers](../RE-002-i3929-elf-value-map/).
There is no full caller match here for arrays or tuple-of-three.

Every paired body also references Unexpected Display via 0x64dfed0
to 0x5c4f380. 4,299 select the 30-byte invalid-type format at
0x44f07a. Four select the 31-byte invalid-value format at 0x446a6b.
Four pairs of Expected Display and rmp_serde Error::custom occur.

| Display | Error::custom | Callers |
|---|---|---:|
| 0x15ebb90 | 0x14a9620 | 136 |
| 0x2d49fb0 | 0x18be120 | 873 |
| 0x452a050 | 0x3046740 | 2,389 |
| 0x57a6f70 | 0x4892290 | 905 |

The 11 helpers including from_utf8 and handle_error match
1,732/1,909 raw and 1,721/1,721 outside 47 fields with equal
frames. Four calls through 0x64df508 agree on imported memcpy.
Four more via 0x64df480 reach 0x6355830 by RELATIVE where the
probe imports malloc. This remains a binding difference.

## Reproduce

Linux AMD64, rustc 1.95.0 (59807616e, LLVM 22.1.2), Python 3.12.3,
NumPy 2.3.5, Capstone 5.0.7 and pyelftools 0.33. [build.sh](build.sh)
copies the [Wave 5 source and lock](../RE-001-node115-foundation-smallmap-content-wave5/)
to ignored storage and substitutes [probe.rs](probe.rs). It retains
O3, checked overflow, ThinLTO, 16 CGUs, serde_core 1.0.229 and
rmp-serde 1.3.0, selects v0 and asks the linker to keep relocations.
Neither probe nor capture is executed. Two builds give PIE SHA-256
`659f93646c80a06900e952daa8cbf766492ece5764e4e194bf996878ffcfecd6`.

```sh
set -eu
p=research/work-items/RE-002-i3929-elf-map-array-relro
(cd "$p" && sha256sum -c MANIFEST.sha256)
for d in i84A i84B; do
    bash "$p/build.sh" "$d"
    python3 -B "$p/check.py" "work/$d" >"work/$d.replay"
    cmp "$p/offline.log" "work/$d.replay"
done
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

[check.py](check.py) extends the [linked comparison](../RE-002-i3929-elf-expected-relro/)
with linked caller and helper checks. For regeneration append
`--register` to its invocation and run `make catalogue`. It uses the
[orderbook emitter](../RE-006-i3915-orderbook-expected-vtables/vtables.py).
[records.json](records.json) lists methods, loads (FDE, instruction),
chosen source and target callers, LEA offsets, hashes, remaining
destinations in field order and offsets into [vtables.bin](vtables.bin).
[offline.log](offline.log) includes raw compiler templates S, field
maps keyed by offset with ELF relocation type, non-table bindings B
(type, probe, target, frequency), helper bytes H and per-label counts.
Controls reject truncated bodies, changed opcodes, shifted diagnostics,
changed header words and missing, shifted or corrupt relocations.

The match establishes diagnostic families. It cannot distinguish all
concrete containers, predict placement, prove execution paths or
close nested helper relocations. No code or literal registrations
and no gate change. Next seek array visitor callers through JSON
and ContentDeserializer using the 0x641ccc8 load sites.

## Rebuild on 2026-12-22

The probes were built again in another checkout and on another machine
before registration on current main. The checkout path is part of the
probe's strings, so its file digest and link addresses differ from the
first build described above. The checker therefore prints the probe
digest without requiring one, finds probe functions through their pairs
instead of fixed probe addresses, and no longer requires an exact number
of raw-equal bytes in relocation fields. The logs hold this rebuild, so
raw counts in the text above can differ from them by accidental matches
inside relocation fields. All object bytes, pointer slots, nonrelocation
comparisons, helper results and controls are unchanged.
A second checkout at a different path will print other probe addresses,
so compare its log with these in the target columns only.

## Withdrawn windows on 2026-12-23

178 of the objects verified here had meanwhile been registered by other
packets on main. `withdrawn.json` lists each address with the window id
that covers it. The checker still compares all objects, but registers
only the others, so the counts above and in the log are comparison
counts and the registry shard is 178 windows smaller.
