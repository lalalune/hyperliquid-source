# RE-001 #3914 · Upper rate formatter unwind closure

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Review base: `33bcdcf2be`. Component: l1-shared. Owned files: this packet
and `tests/test_l1_shared_high_rate_unwind_115.py`.

## Question and observations

Do the independently reconstructed PriorityRate and Decibps formatters also
reproduce their exception-unwind metadata? The earlier
[rate packet](../RE-001-node115-l1shared-high-rates/README.md) left unwind open.
This packet compares those four complete FDEs, strictly inside the upper
partition, without changing code-window credit or any acceptance gate.

| Node ELF VA | Extent | CIE | FDE | CFI including padding |
| --- | ---: | ---: | ---: | ---: |
| 0x50d8a20 | 296 | 24 | 68 | 51 |
| 0x51f5840 | 293 | 24 | 68 | 51 |
| 0x53d4ce0 | 296 | 24 | 68 | 51 |
| 0x5960b20 | 293 | 24 | 68 | 51 |

All four use the same target CIE at `0xca6ed8`, augmentation `zR`, code
alignment 1, data alignment -8, return register 16 and pcrel/sdata4
initial-location encoding. These records have no LSDA or personality.
The 296-byte and 293-byte instances differ in their epilogue CFI advance
(0x74 versus 0x71). They cannot be treated as identical unwind twins.
Addresses, file offsets, raw bytes and raw mismatch positions are retained
in records.json for both ELFs.

## Implementation and evidence

Change types: non-ui

Proof of change: Reuses the committed independent Rust probe from the rate
packet. Two isolated builds use rustc 1.95.0, edition 2021, opt-level 3,
ThinLTO, checked overflow and linker `--emit-relocs`. This std-only static
formatter probe needs no Cargo registry dependencies or allocator calls;
no allocator-profile claim is made. Neither ELF is executed. All source and
helper input hashes and tool versions are recorded. The full rebuilt ELFs
and complete comparison records agree between builds.

The verifier rechecks the full 1,178 code bytes outside their 32 relocation
fields, including the instruction kinds, literal contents and lengths,
vtable callbacks and integer formatter destinations in both images. It
reuses the rate packet's helper-body comparisons, with their transitive
relocations still open. No target operand is inserted into compiled code.

CIEs and CFI programs compare byte for byte without normalization. FDE
normalization excludes exactly bytes 4..8 (CIE backreference) and 8..12
(initial location). Both fields are decoded and bound independently to the
matching CIE and function. Length, extent, augmentation and every remaining
byte must agree. Each `.eh_frame_hdr` entry must resolve to that exact FDE.
This is address normalization for metadata, not placed code credit.

Test results: Run from repository root:

```sh
python3 -B research/work-items/RE-001-node115-l1shared-high-rate-unwind/verify.py
python3 -B -O -m unittest -v tests/test_l1_shared_high_rate_unwind_115.py
(cd research/work-items/RE-001-node115-l1shared-high-rate-unwind && sha256sum -c MANIFEST.sha256)
```

Runtime logs: [offline.log](offline.log) records two builds, four comparisons,
32 rejected mutations and the unit tests. Controls mutate actual linked ELF
start pointers, CIE backreferences and header FDE pointers, plus record
length, range, CIE encoding and CFI. Swapping the two extent classes fails.
Unit tests additionally corrupt every unmasked FDE byte, every CIE byte and
every CFI/padding byte, and authenticate the target records and helper inputs.

## Limits

This closes only unwind-record identity for four existing formatter windows.
It neither establishes a component denominator nor closes caller-supplied
writer behavior, helper transitive references, global layout or whole-ELF
identity. Type names remain the earlier packet's inference. No new windows
are registered and `identity` remains false. The next bounded question is
unwind closure for the upper Float formatter at `0x44db400` and its numeric
dispatch helper.

Repository checks: `make verify` and the five tests across this packet and
the original rate packet pass. The overlap scan is empty. The full
`make test` run was interrupted at file 28/3399 and is **not** claimed green.
Its missing generated FDE-index failure was repaired with `make fde-index`;
the failing ABCI test passes on rerun. Catalogue regeneration also refreshes
stale baseline output from earlier merged work; it awards this packet no
new code bytes.
