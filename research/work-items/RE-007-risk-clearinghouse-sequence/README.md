# RE-007 #3916 · Clearinghouse binary sequence readers

Risk, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source references dde745ba14 and c63211e846. Can one 19-field Rust model
reproduce both binary fallback visitors including the landing pads?
One shared object body, two distinct complete FDEs. No gate change.

## Evidence

Addresses are ELF VAs with exclusive ends. [offline.log](offline.log)
contains call slices, raw compared bytes, helper results, data references,
decoded unwind records and controls.

| Visitor | FDE | LSDA | Caller and direct site |
|---|---|---|---|
| 0x184b270..0x184c3a9 | 0x1088c48 | 0x1a53a0 | [0x1beb080,0x1bf03eb) at 0x1bec9a5 |
| 0x2fd1aa0..0x2fd2bd9 | 0x11c4c98 | 0x296110 | [0x3274e70,0x327a352) at 0x3276828 |

Both visitors start with a 0xbe8-byte frame. At +0x22 they reference
0x641f0e0 and 0x64646c0 respectively, selecting the expectation
`struct Clearinghouse with 19 elements` at 0x5cad64 and 0x795630.
The first length error at +0x3a passes index zero. The null and end
checks precede the first unsigned load at +0x98 and PerpMeta call
at +0xac. Each later field has a byte visitor, reached through a seed
for fields 6 through 18. The verifier follows these calls and the
Expected tables to all 19 text literals in each copy.

Three observations distinguish this layout. Offsets are from each start.

* The +0x549 seed expects `tuple struct UsdcNtl`. The following +0x587
  seed expects a map and its absent arm constructs 0, 8, 0, 0. This
  agrees with the fee preceding the daily map in the
  [serializer and matcher](../RE-008-clearinghouse-fields-115/).
* The calls at +0x85b and +0x89e share a Time reader. The first missing
  arm reaches the length error for index 12. The second uses 0xf6401a
  at +0x8cf and zero for the remaining eight bytes. At +0x8e6 the next
  seed expects `tuple struct UsdcNtlScaleSerde`. At +0xb3f the enum
  seed expects `enum MainOrHip3`, consistent with the earlier
  [seed comparison](../RE-002-node115-serde-main-hip3-sequence/).
* At +0xd86, +0xd9e and +0xe4e the copies use 232, 432 and 304 bytes.
  The +0xe5e size of 0x4a8 covers the contiguous prefix copied at +0xe66.
  Later stores include the f64 at output +0x4e0 and a byte at +0x509.
  The tests check all 19 serializer offsets and the inferred 0x510 stride.

## Implementation and limits

[fields.rs](fields.rs) uses the adjacent [Oracle model](../RE-007-risk-oracle-sequence/),
the MIT field leads in RE-008 and the rate adapter from
[the earlier reader packet](../RE-007-risk-clearinghouse-seq-read/).
The exploratory RE-001-node115-foundation-bytes-visit-seq-cgu harness
at 16 codegen units emitted a 4436-byte Clearinghouse visitor and put
the daily map before the fee in source. The current probe also changes
the nested layouts, rate and default time. That length difference
cannot be assigned to one change alone.

[run.sh](run.sh) combines the shared type declarations with fields.rs
under work/ and uses locked risk-question-rmp dependencies. It builds
twice per iterator set with rustc 1.95.0, 16 units, opt-level 3,
overflow checks and local ThinLTO. The first set retains the f64 map
iterator. The second retains the daily map and additional Oracle
iterators instead. These choices reproduce both sets of Oracle drops,
737 and 1172 bytes. Original inlining and codegen settings are unknown.

One [4409-byte object body](bodies.bin) is stored at offset zero for
both independent target comparisons. Each has 4045 raw equal bytes,
4009 of 4009 equal outside 100 four-byte PC32, PLT32 or GOTPCREL
operands and 4409 equal after S+A-P placement at fixed destinations
with A = -4. The verifier requires 30 distinct symbol bindings in each
copy and exact repeats of object bytes, relocations and decoded frame.
[records.json](records.json) preserves full names and outputs. Replay
across roots normalizes only compiler symbol IDs as in the
[ReferenceOracle packet](../RE-007-risk-reference-oracle-bin/).
CIE, CFA, personality, LSDA, types, filters and 36 call-site rows
per copy agree. The serde_core value.rs overflow Location agrees on
line 1096 column 17. Path lengths differ (60 versus 64).

40 of 46 direct helper comparisons qualify outside relocations.
The following unmatched drops are the cost of using layout surrogates.

| Type | Built | First target | Second target |
|---|---:|---|---|
| PerpMeta | 556 | 0x189e700, 286 | 0x3026520, 376 |
| UserStates | 351 | 0x18a4550, 861 | 0x302cd20, 1005 |
| MainOrHip3 | 328 | 0x189db00, 863 | 0x3025900, 901 |

Only the visitors enter the risk shard. Helper comparisons include
shared functions and supply no new credit. This specialization rejects
any unsigned first byte as PerpMeta. Later fields are static evidence.
Successful array and map loads, actual nested field types, conversion
semantics, transitive data and helper closure and complete ELF linkage
remain open. Next recover the PerpMeta table and universe drops using
the 0x189e700 and 0x3026520 exit paths.

## Reproduce

Run at the repository root on Linux x86-64 with the cached dependencies,
Python 3.12, Capstone 5.0.7 and pyelftools 0.33.

```sh
p=research/work-items/RE-007-risk-clearinghouse-sequence
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/run.sh" >work/clearinghouse-sequence.log
cmp "$p/offline.log" work/clearinghouse-sequence.log
python3 -B "$p/register.py"
make verify catalogue-check
```

Three Rust tests cover layout, empty and truncated inputs, and all
256 first bytes with and without a suffix. Placement rejects one
low-bit mutation per byte per copy plus both shifts. The mask alone
accepts exactly the 400 mutations inside relocation fields per copy.
Only probe tests execute. The captured ELF is read statically.
