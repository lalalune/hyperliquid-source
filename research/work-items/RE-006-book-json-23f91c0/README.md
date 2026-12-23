# RE-006 #3915 · Pretty JSON Entry and Levels call targets

Orderbook, Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 99dbb52ccc. Static comparison, no gate change.

## Observations

Do the first two groups share a single occupied Entry writer? Only the
first pair does. These eight ELF VA ranges each cover one complete .text
FDE. Caller offsets are hex offsets of direct call opcodes. For Levels
the last column gives the nested map writer followed by its value
writer. For Entry it gives the order writer and the function reached
at +4d7 or via +299 and +5a. Names are inferences from the earlier
[serde probe](../RE-006-node115-orderbook-serde-types/).

| Range | Type | Caller + offsets | Nested call | Child |
|---|---|---|---|---|
| 23f91c0..23f93c6 | Levels | 22f79d0 +e7 +1b4 | 25a8ab0 | 257b380 → 24000f0 |
| 23f93d0..23f95d6 | Levels | 22f71e0 +e7 +1b4 | 25a08a0 | 253c230 → 23ffcc0 |
| 38ce1d0..38ce3d6 | Levels | 4654660 +11b +1da | 465d9c0 | 4611990 → 4496060 |
| 38ce3e0..38ce5e6 | Levels | 464be20 +11b +1da | 465fc00 | 4612fc0 → 4495c70 |
| 2404b10..2404e87 | Entry | 25b8620 +1af | 25dc2b0 | 2599c00 |
| 2405200..2405577 | Entry | 25a2910 +1af | 25dc2b0 | 2599c00 |
| 4219310..4219687 | Entry | 464e850 +1af | 449a510 | 44f44c0 → 449b200 |
| 4219690..4219a07 | Entry | 4650810 +1af | 4499740 | 44f4ba0 → 449b660 |

## Reproduce

Use repository root on Linux x86-64, Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33 and rustc 1.95.0 (59807616e). Reuse the locked MIT
probe twice in separate fresh Cargo homes and targets. The second
probe in the build script uses 32 CGUs, opt-level 3, overflow checks,
ThinLTO and save-temps. Only those serde-types objects are consumed.
Cargo.lock SHA-256 is
`7bd50177a2d9b5b7994ed336342fd533136b05aff7a19142c1ac35594b961c6e`.
No executable is run.

~~~sh
p=research/work-items/RE-006-book-json-23f91c0
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash research/work-items/RE-006-book-writers-23f7e60/build.sh
python3 -B "$p/link.py" > work/i90/json.log
cmp "$p/offline.log" work/i90/json.log
python3 -B -m unittest tests.test_orderbook_serde_types_115
~~~

The original unplaced objects are indexed in the prior packet by
source_offset in records.json and bodies.bin. Here placed.bin contains
the full bodies concatenated in offline.log order. The log records
addresses, input and output hashes, trial mismatches in decimal, and
each RELA as hex offset, decimal type, role and destination VA. Use
link.py --prepare for the blob alone or --register for the existing
[Entry registrar](../RE-006-i3915-entry-levels-link/link.py), then
make catalogue and make verify catalogue-check. Only the eight existing
orderbook IDs change. Their prior candidates retain the raw comparison.

## Placement and controls

This is target-assisted placement. The filters were selected after
examining #115. At replay, read the levels literal from the named
MessagePack peers 23f8dd0 and 38ce820. Check the vacant writers
2385020 and 41d5560 against their earlier unplaced builds. Their key
references point one byte before o, and their reserve and string calls
distinguish the groups. The adjacent serde_json Locations reference
lines 2032 and 2022, column 9. Group two uses different Location
pairs for Levels and Entry. The separate pair comes from 38cac80.
Check the target RELATIVE pointers, file path suffix and compiled
Location records. Prefixes differ. Validate the three zero GOT slots,
memcpy GLOB_DAT and both overflow RELATIVE destinations separately.

Search all FDEs for 367-byte writers with reserve at +161 and a +11d
callee calling 2389af0 or 37c5dd0 at +155. Two qualify per group.
The 1881-byte writer with reserve at +565 is unique. Two 862-byte
writers have the second reserve target at +300. Try all members of the
respective sets without using a subject displacement as a link value.
Each assignment has exactly one match. All six alternative assignments
fail at the nested call starting at +66 or +172.

The two builds agree on code, relocation records and frames. Across
5,620 bytes in eight extents, 5,178 bytes agree before placement.
All 5,620 agree after applying S-4-P to 24 PC32, 68 PLT32 and 28
GOTPCREL fields, with no masks. All eight placed FDEs (704 bytes)
and the shared 24-byte zR CIE at ca6ed8 agree. There is no LSDA.
Reject low-bit corruption at every byte, 16 length changes, eight
altered addends, eight swapped panic Locations and four mutations per
frame. Duplicate callers and alternate Rust symbols add no credit.

The probe uses opaque payloads. The assignments establish call targets
conditionally, leaving market names and payload semantics open. No
new function, helper, vtable, dynamic content or data credit. Component
ownership, behavior and whole-ELF identity remain open. Next test
argument promotion at the final order ID field of 449a510 and 4499740.
