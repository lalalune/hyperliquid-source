# RE-004 #3908 · Recover the second tag test and return stores at 0x3c4a9b0

Assets, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline 01977902f9. One relocation-qualified FDE in the
[assets inventory](../RE-004-node115-assets-mapped-inventory/inventory.tsv).
The [prior comparison](../RE-004-paired-quote-115/) at 6b1e0639b7 is retained
as a negative control. No gate change.

## Reproduce

From repository root on Linux x86-64, using the cached locked risk dependencies,
Python 3.12.3, pyelftools 0.33, Capstone 5.0.7 and rustc 1.95.0 (59807616e).
Only the independent Rust tests execute. No target execution.

```sh
p=research/work-items/RE-004-paired-response-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/replay.sh"
b=artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x3c11754 --stop-address=0x3c11760 "$b"
objdump -d -Mintel --start-address=0x3c4a9b0 --stop-address=0x3c4ac15 "$b"
make verify catalogue-check
```

The initial recording used `bash "$p/replay.sh" --generate`. To reproduce
the registration on a clean base after recording, use the existing assets
registration script with this packet's census module and regenerate.

```sh
PYTHONPATH=$p:tools python3 -B -c 'import runpy;runpy.run_path("research/work-items/RE-004-node115-spot-pair-books/register.py")'
make catalogue
```

[Replay](replay.sh) builds the projection twice with 16 codegen units,
edition 2024, optimization level 3 and checked overflow.
[Offline log](offline.log) includes versions, hashes, comparisons and tests.
[Checker](census.py) reuses the prior packet's pinned ELF and relocation
functions. [Records](census.json) hold target bytes, FDEs, references and
hashes. [Object bytes](bodies.bin) are the unplaced rustc function section.

## Observations

Linked ELF VAs, file offset VA minus 0x1000 for code. At 0x3c11754 a
call through 0x64e9620 selects [0x3c4a9b0,0x3c4ac15). The caller compares
the result tag with 1. Eleven INT3 bytes separate the FDE from the next
indexed entry. The object and target CIE agree, as do the FDE range,
augmentation and CFI bytes after the length, CIE displacement and initial PC.
Neither uses an LSDA.

The input index selects a 32-byte pair. The first word is looked up
through +0x48. A miss stores error 3. The resulting key selects a row
through +0xd8 or produces error 4. The two calls to 0x469f430 at
0x3c4ab2c and 0x3c4ab46 use flags zero and one on members 32 bytes apart.
Both calls precede the error checks. At 0x3c4ab4b TEST selects the first
error on bit zero set. At 0x3c4ab74 CMP selects the second on equality
to one. Invalid tag 3 would distinguish those tests. With two successes
the unsigned comparisons skip absent (zero) words, taking the larger first
and smaller second price. At 0x3c4abcc through 0x3c4abd7 the stores write
prices at +16 and +24, then the key at +8.

## Implementation and comparison

[paired.rs](paired.rs) adapts the earlier MIT Rust model. Consuming the
first array entry with replace leaves the second in its slot, recovering
the CMP and register choices. With the earlier Result wrapper six bytes
still differed at the final stores. An enum with named success fields
declared prices then key gives the observed store sequence and physical
offsets. These are code generation choices. The source type names,
use of replace and relaxed atomic token storage remain inferences.

The old model had 543/613 raw equal and 28 differences outside relocations.
The new one gives 571/613 raw and 565/565 outside the twelve four-byte
fields. Six PLT32 calls, three PC32 locations and three GOTPCREL bounds
calls use addend -4. Checking opcode, role and linked destination and
placing S + A - P reproduces 613/613 bytes. Only this start matches among
35 equal-size text FDEs. Flipping bit zero in each source byte separately
and in each linked displacement rejects 625 mutations. Tests cover result
layout, empty and populated maps, both orientations, missing levels,
signed extremes, complement bounds, first error precedence, a panic on
the eager second read and the one-past-end input index.

## Remaining gaps

The two hash symbols and two map probes still match their previous
unplaced sections and qualify outside relocation fields. Their transitive
placements remain open. The side reader still builds to 927 versus 991
bytes. No credit for helpers or copies. Target source locations, including
spot_meta.rs 590:25, and the bounds GOT destination are checked, but source
data and panic implementation identity are open. No vtable calls observed
in this body. Component ownership closure, linked ELF and original build
graph remain unresolved. Next compare the tree and deque iterator paths
of 0x469f430 with the 0x37c5dd0 step out of line.


## Review fix, 2026-12-23 (assets lead)

Node 115 loads the panic Location `l1/src/spot_meta.rs:590:25` in 0x3c4a9b0; the harness had that code in `paired.rs`.
It is now `Meta::spot (used by quote and peer, so both index sites share the one Location node 115 has)` in `l1/src/spot_meta.rs` (a `[path]` module, placed on that line and column) and
`replay.sh` passes `--remap-path-prefix PACKET/=` so rustc writes the file name as node 115 does.
bodies.bin is byte-identical. census.json was regenerated with replay.sh --generate: one anonymous rodata symbol index changed (the Location constant). offline.log also shows a new digest of src/node115-base/src/l1_map.rs, which main changed after this packet landed.
After the change `tools/panic_locations_115.py` reports 0 first-party Locations without harness code.
