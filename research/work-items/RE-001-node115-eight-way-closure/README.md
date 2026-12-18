# RE-001 #3929 Caller and descriptor closure of eight node #115 inventories

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The [updated inventory](../RE-001-node115-error-object-tables/README.md)
reconciles later allocations, including the consensus replay projections.
Historical snapshot `c295a14cf14d0dd3c99a112faa2e4c4890becad5` plus the
[12 independent empty ABCI visitor comparisons](../RE-001-node115-abci-leaf-visitors/README.md).
Static only. No gate or progress edits.

## Proposed working sets

These are measured candidate inventories for review. Only the existing
constants denominator is sufficiently scoped here to retain as a full
total. Do not promote the other seven counts to total_function_windows.
The counts use one complete ELF VA interval per start, including separate
emitted copies, with no extra count for repeated paths, registrations,
callers or descriptors. Shapes group possible twins. Target-aware groups
also require identical decoded reference vectors. Neither group count
substitutes for comparing every emitted body.

| Component | Intervals | Raw | Reloc only | Different | Unequal extent | Uncompared | Shapes | Target-aware | Exclusive leads outside |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| foundation | 5685 | 279 | 5229 | 0 | 0 | 177 | 2053 | 5025 | 690 |
| serialization | 224 | 133 | 90 | 0 | 0 | 1 | 132 | 197 | 15 |
| storage | 180 | 64 | 112 | 0 | 0 | 4 | 91 | 169 | 45 |
| transport | 213 | 93 | 111 | 0 | 5 | 4 | 122 | 192 | 24 |
| node-runtime | 666 | 164 | 472 | 0 | 2 | 28 | 281 | 509 | 122 |
| consensus | 651 | 181 | 449 | 0 | 0 | 21 | 352 | 502 | 118 |
| abci | 2046 | 511 | 1515 | 0 | 0 | 20 | 718 | 1561 | 358 |
| constants | 47 | 43 | 4 | 0 | 0 | 0 | 28 | 46 | 0 |

9,712 intervals, 9,450 raw or relocation-qualified comparisons, 7 additional
unequal extents and 255 open. Raw and relocation columns
inherit the catalogue comparison level, including unresolved placed-source
and shared-source concerns. They do not certify source provenance or operand
identity. Only the 19 visitors and the deque experiment below have fresh
build results in this series.

## Reproduce

Repository root with the snapshot in Git history. Python 3.12.3, Capstone
5.0.7, pyelftools 0.33 and rustc 1.95.0. No captured code runs. Use ordinary
Python with assertions enabled. All output except the optional regeneration
stays under work/.

```sh
d=research/work-items/RE-001-node115-eight-way-closure
mkdir -p work/temp
python3 -B research/work-items/RE-001-node115-abci-leaf-visitors/census.py
python3 -B "$d/scan.py"
python3 -B "$d/inventory.py"
TMPDIR="$PWD/work/temp" python3 -B "$d/deque.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
gzip -dc "$d/inventory.tsv.gzip" | awk -F '\t' 'NR==1 || $3=="serialization"'
gzip -dc "$d/edges.tsv.gzip" | awk 'NR==1 || $1=="2cef8f0" || $4=="24e8860"'
```

Append `--write` to inventory.py or deque.py for regeneration.
[summary.json](summary.json) binds decompressed rows by SHA-256.
The scan uses the existing RE-001 fde-component-ownership Image and
Location parser and tools/fde_extents.py. The intermediate JSONL digest
is checked before joining the graph.

## Evidence and decisions

* [inventory.tsv.gzip](inventory.tsv.gzip) contains 37,080 rows. Filter the
  member column for the table above. A dash keeps a boundary or competing
  allocation visible. Mapped and entry columns refer back to the respective
  mapped-inventory TSV and records.json, or RE-015 constants-denominator.
  Location entries give instruction/record/source and literals give
  instruction/object, in hex. Literals use exact mapped addresses and
  verified strings of at least 12 bytes plus selected table anchors.
  Strings and bracket membership alone grant no ownership.
* All 135,313 .text FDEs decode through their exclusive ends. The
  [149,008 incident edges](edges.tsv.gzip) are hex source, instruction,
  kind, destination and slot (zero for direct references). Keep calls,
  inter-range jumps, address-taking LEAs and relocated memory references.
  A table candidate has a null or FDE drop word, plausible size/alignment
  and a relocated first method. Follow consecutive relocated methods up
  to a gap or another header. These are possible uses. Data slots cover
  .data.rel.ro, and unseen slots lack a recovered consumer. A table
  reference does not prove every method executes. GOT loads are uses,
  not necessarily calls. Branches without resolved FDE starts and other
  indirect sites are counted separately.
* All components compete for exact whole-range catalogue assignments,
  including explicit dependency tags. Compare every target hash. Retain
  failed first-party candidates for review. Next use unopposed named
  entry points, then single-component panic Locations in the mapped set
  with a non-self incoming edge. Multiple first-party source components
  without a registry decision remain mixed. The mapped set can itself
  derive from Locations, so corroboration is limited. A generic or an
  inlined assertion can still be caller-owned. Foreign-only Location
  users are held separately. An unregistered helper receives an exclusive
  lead only if every observed non-self user already agrees and there is
  no unused data slot. Iterate to stability. Cycles, mixed users and
  unseen consumers can prevent propagation. Caller components and
  direct_frontier distinguish shared use, tagged dependencies and
  cross-component paths. No exclusive lead alone enters the proposed set.
* For sibling discovery only, scan.py clears a trailing four-byte
  displacement equal to the decoded external branch or RIP delta.
  The two group columns give the first global representative. No
  comparison credit follows from this heuristic. The stricter key
  includes offsets, kinds and addresses, including slot addresses.
  It does not recursively establish slot contents or dynamic dispatch.

### Component observations and controls

- **Foundation** has three 996-byte siblings at 0x2dc4330, 0x3cdf6b0 and
  0x4dd0ad0. Their +195 calls reach 0x234a110, 0x3dc54a0 and 0x5b77070.
  The Location objects differ too. This is a negative control for
  transferring a masked match. The only foundation slot without a direct user,
  0x64bebc8, is reachable through another descriptor. The LEA at
  0x5bd784a selects 0x64bebe8, stored at [r14+16]. Its +40 relocation
  at 0x64bec10 points to 0x64bebc8. Both headers have size 56, alignment
  8 and drop 0x5bd79f0. The secondary first method 0x2f1ee20 equals
  the primary second method. This suggests trait upcasting. Keep the
  indirect path separate from direct table references.
- **Serialization** has one open member at 0x24e8860, reached by
  0x27027d1. It counts a deque with stride 96, a 20-byte prefix, two
  calls to 0x2788050 and one final byte. The overflow Location is
  enc/write.rs line 78 column 9. The [build results](deque.json) reuse
  RE-005-node115-serialization-size-frontier-wave1/harness with its
  rebuild.py flags (edition 2021, opt-level 3, checked overflow, v0,
  ThinLTO). Both plain and peekable paths at 1, 2, 3, 4, 5, 8 and 16
  CGUs yield only 530 or 532 bytes when emitted. The 530-byte sibling
  0x24e82a0 passes at three CGUs. No truncation, mask or registration
  for the 536-byte target. The sibling is vendored. This one may also
  need dependency attribution despite its fork Location.
- **Storage** has open db_home paths at 0x25d3f20, 0x4468e30 and
  0x59ffa30, plus 0x57c6530 with inlined RocksDB option code.
  0x4468e30 has both ABCI and storage users.
- **Transport** now has a relocation-qualified comparison at 0x47710e0. Its
  ip_semaphore.rs Location and consensus user coexist with inlined
  Tokio semaphore code. Five unequal extents are separate.
- **Node runtime** keeps the dependency-tagged C main 0x2cef8f0 outside.
  Its LEA at 0x2cef8f7 selects Rust entry 0x2cd8370, which calls
  0x2ae1690 at 0x2cd83a2. Table 0x6440b48 also reaches the registered
  Rust callbacks. The entry comes from RE-001-node115-entry-start.
- **Consensus** includes the named 0x2e07a00 vote path even without a
  panic Location. 0x2e11b00 has consensus, foundation and constants
  Locations and stays mixed.
- **ABCI** withholding all 19 visitor comparisons puts all 19 into exclusive
  rounds 1 and 2. The 0x26684dc table reference reaches 0x141b610
  via slot 0x643df28. Direct-only 0x23924f0 and 0x2b81650 have no such
  slots. This is a consistency check on a selected family.
- **Constants** retains 47 first-party intervals and excludes the 27
  dependency rows of C3. Three additional constants-tagged comparisons
  at 0x14c1cb0, 0x22e1f90 and 0x57d15b0 fall outside the reviewed scope.
  They remain visible in the allocation column. Including these would
  give 50 registered intervals, pending an ownership review. All 53 resolved external destinations from
  this set are dependency-tagged. The mixed consumer 0x2e11b00 tests
  that a constants Location does not enlarge the denominator.

The measured sets omit functions without FDEs, unresolved indirect
targets and interior entries. Split functions, ownership conflicts,
private dependency changes, data, vtables, unwind and link identity
remain open. Next resolve the 0x24e8860 generic allocation and the
dynamic use of the secondary table at 0x64bebc8 before expanding either denominator.
