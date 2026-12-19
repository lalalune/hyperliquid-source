# RE-001 #3929 · Exchange.Locus.ust entries

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static ELF VAs with exclusive ends. Based on b2dafff86a and the
[UserState field reader](../RE-001-node115-l1-ust-key/) from f1f50982a5.
The question is what the sequence reader passes to the 96-byte entry
collector and which helpers belong to exchange.

## Evidence

The [previous ancestry walk](../RE-001-node115-l1-ust-key/offline.log)
starts at 0x40908e0 and follows Locus.ust through 0x3fc3510.
In the collector [0x470ab70,0x470aef7), 0x470ac16 calls
[0x3f726a0,0x3f72afc). The latter consumes a pair. At 0x3f727e6 it sets
length 20 for the hex reader called at 0x3f727f4. The second element
call at 0x3f72943 reaches [0x40630d0,0x406416a). Its output byte 62
is tested against 2 at 0x3f72955. The outer reader writes this byte at
+86 on success and uses 2 for an absent pair. The collector checks
3 at 0x470ac2b and 2 at 0x470ac79 before hashing at 0x470acf3 and
calling IndexMap insertion at 0x470ad26. The collector comparison follows below.

The row calls the field discriminator at 0x4063380. [check.py](check.py)
walks each branch of its 11-way switch at 0x7c071c past the duplicate
guard to the first calls, checks the corresponding error key, and
checks the list decoder independently. [offline.log](offline.log) gives
the tag order, offset, guard, map call, decoder, sequence call and
immediate sequence destination. The stores at 0x4063f10..0x4063f58
and compile-time layout checks in [row.rs](row.rs) agree.

| Field | Offset | Inferred Rust representation | Map decoder | Absent |
| --- | ---: | --- | --- | --- |
| ln | 0 | u64 | 0x3ef2dc0 | 0 |
| R | 8 | usize | 0x3ef3110 | 0 |
| C | 16 | i64 | 0x3fbc6a0 | 0 |
| P | 24 | i64 | 0x3fbc6a0 | 0 |
| t | 48 | Time | 0x3fd2100 | epoch |
| no | 32 | usize | 0x3ef3110 | 0 |
| f | 62 | bool | 0x3fd2570 | false |
| r | 40 | usize | 0x3ef3110 | 0 |
| a | 60 | UserAbstraction | 0x3c2a060 | tag 0 |
| s | 61 | Option<bool> | 0x4515460 | None |

The map defaults at 0x4063b70..0x4063c38 clear absent integers,
mask the bool, convert tag 5 to 0 and tag 3 to 2. Both time paths use
0xf6401a with zero seconds and nanos (0x4063c22 and 0x4063db1).
The 109-byte sequence helpers for f, a and s at 0x3ef1130, 0x3eee8b0
and 0x3eef2d0 differ in the missing-element byte at +100 (2, 5, 3).
Each rejects the other two models even with call fields masked.
Their second calls select the same decoders as the map.
This narrows the [earlier probe](../RE-002-node115-serde-user-abstraction/probe/src/main.rs)
and [64-byte placeholder](../RE-008-fam-a-order-decoders/state/l/src/locus.rs).
Transparent wrappers, field meanings and the actual time parser remain open.

## Implementation and comparison

Two clean offline builds extend the existing [derived reader harness](../RE-002-node115-elf-json-struct-readers/)
in scratch directories with its locked dependencies and reuse the
earlier five-variant UserAbstraction. The entry visitor takes the address
of the generic next_element to retain its compiled seed. Hash and time
parse internals are stand-ins. The log and [windows.json](windows.json)
retain the two whole STT_FUNC comparisons and the [object bytes](bodies.bin).

* The pair seed has one relocation-qualified hit. 1,009/1,116 bytes
  agree raw and 1,004/1,004 outside 28 fields. 22 destinations also
  follow from other rebuilt second-crate readers. The other six use the
  observed row address, three tuple vtable references and two locations.
  Shortening, extending, flipping the first bit or dropping the first
  relocation fails.
* The row reader agrees on 3,927/4,250 raw and 3,922/3,930 outside
  80 fields. 64 destinations transfer from other readers. The remaining
  16 use observed placement. The non-relocation differences at +485,
  +517, +1034, +1523, +2244, +2552, +2744 and +2788 exchange the
  stack displacements 0x80 and 0x88 for the presence flags of C and no.
  All eight remain mismatches. No instruction or stack operand is patched.
* Masks use only four-byte compiler PC32, PLT32 and GOTPCREL fields.
  The placed CIEs, 84-byte FDEs, and 64/80-byte exception tables agree.
  Both Expected vtables, formatters, strings, jump tables and duplicate
  keys are checked. Location comparison uses the earlier reader study's
  read.rs 597 to 570 line mapping. The paths and release differ.
  Of 33 distinct helper destinations 25 have code matches outside fields
  (7,463 bytes of extent), including the already counted 0x41fe460.
  Eight remain unresolved by this build, listed as False in the log.
  The unwind PLT edge is separate. This does not establish recursive
  helper, data, or whole-link identity.

### Sequenced map collector at 0x470ab70

[map.sh](map.sh) specializes the
[part 16 harness](../RE-002-node115-vendored-p16-alt-instances/) with
SeqMap of User and the ten-field UserState in place of the token
parameter layout proxy. The 776-byte wrapper at 0x3fc3510 matches and
its +195 relocation selects Pairs::visit_seq. The visitor's +167
relocation selects the exact pair seed, whose +676 relocation resolves
to the same imperfect row model. These three object edges close the
type chain even though the wrapper alone accepts other 96-byte entries.

The plain visitor is 836 bytes. Retaining get_index_of, get_mut and
swap_remove from the [SeqMap study](../RE-001-node115-foundation-p07-seqmap-rmp-readers/)
separates the hash call and produces 903 bytes in both builds.
817 agree raw, 813/813 outside 21 four-byte fields and two three-byte
TLS instruction prefixes. The GOTTPOFF fields at +34 and +774 name
RandomState keys. Both use -0x450 from the
[exchange witness](../RE-006-book-readers-31f1170/) at 0x2fb0190.
The registry checks the register-preserving initial-exec to local-exec
rewrites. The probe rejects each low-bit opcode flip. The empty table
at 0x648f9c8, its 16 control bytes, the hashbrown source suffixes,
lines and columns, CIE, FDE and 60-byte LSDA agree. Full paths differ.

The duplicate branch builds the bytes of `duplicate key` at
0x470ad4d and 0x470ad5b with overlapping stores. The error cleanup
at 0x470ae12 computes capacity times 32 times three. The key hash,
custom error and map drop helpers match outside relocation fields.
The compiled insert_full is 1,263 bytes versus 1,088 at 0x3ed0850.
The [prior match](../RE-002-node115-indexmap-wave21-core-link/)
does not fix that discrepancy in this integrated build. GOT destinations
are checked for FDE membership, without claiming allocator identity.

## Inventory delta

Against the fixed size-reader snapshot plus the key packet, count the specialized
collector once under exchange, based on the single Locus.ust chain
and pair destination. This is an inferred allocation. The generic
SeqMap source is shared. The proposal becomes 884 exchange members. The row moves from open to different,
giving 876 compared including three failures and eight open.
Across the eight components that gives 9,460 members, 9,371 compared
including 67 failures and 89 open. Allocate the pair to exchange with
dependency vendored-crates. Its generic serde_json code adds zero owned
members. Do not add the earlier field reader, shared formatters or
other helper matches again. No gate change. Next isolate the insert_full
extent difference and compare the alternative codec's row layout.

For a later cut, [inventory_delta.py](inventory_delta.py) reruns
the [eight-component walk](../RE-001-node115-l1-size-readers/)
at aa193c41c46870da0a887dcfba57c7c8d91f579e plus the four comparisons
in the two ust packets. [delta.tsv](delta.tsv) replaces the owner,
extent and result for eight starts and appends 43 to the previous
[members](../RE-001-node115-l1-size-readers/members.tsv). No removals.
Each row includes a witness edge or other supporting metadata.
The previous column refers to that member list. The new, removed and
changed line in [inventory.log](inventory.log) uses the original walk's
older tracker baseline. That log also pins the complete recomputed lists
and counts each target start once. Failures are included in compared.

| Provisional component | Members | Compared | Failures | Open |
| --- | ---: | ---: | ---: | ---: |
| action-wire | 4161 | 4150 | 1 | 11 |
| action-dispatch | 717 | 666 | 0 | 51 |
| exchange | 891 | 883 | 3 | 8 |
| orderbook | 1316 | 1310 | 28 | 6 |
| risk | 906 | 901 | 25 | 5 |
| assets | 828 | 820 | 4 | 8 |
| fees | 421 | 421 | 6 | 0 |
| vaults | 260 | 260 | 0 | 0 |
| Union | 9500 | 9411 | 67 | 89 |

The union includes 2,465 raw and 6,879 relocation-qualified only.
The walk leaves 2,853 unresolved starts across mapped, reachable and
dependency-crossing paths. Their ownership could change all eight
proposals. Even zero open among selected members cannot settle identity.

## Replay

Linux x86-64, rustc 1.95.0 (59807616e), LLVM 22.1.2, ThinLTO, 16
codegen units, Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33.
From the repository root, using unused output paths, without running
the node or any probe executable. The map builds link offline.

```sh
set -eu
p=research/work-items/RE-001-node115-l1-ust-row
make fde-index
bash "$p/build.sh" work/row81b
bash "$p/build.sh" work/row81c
mkdir -p work/it81
bash "$p/map.sh" work/it81/mapA
bash "$p/map.sh" work/it81/mapB
bash "$p/map.sh" work/it81/plain plain
python3 "$p/check.py" work/row81b work/row81c work/it81/mapA work/it81/mapB work/it81/plain >work/ust-row.log
cmp "$p/offline.log" work/ust-row.log
python3 "$p/inventory_delta.py" >work/ust-inventory.log
cmp "$p/inventory.log" work/ust-inventory.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
make verify catalogue-check reproduce
```

Append --register to the comparison command to replay registration,
then run make catalogue.
