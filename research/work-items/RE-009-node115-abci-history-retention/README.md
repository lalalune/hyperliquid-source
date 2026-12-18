# RE-009 #3923 · History retention in the ABCI callers at 0x2d23610 and 0x2d25620

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 452ac0d3a9 with the ABCI history-promote allocator probe. All addresses are
ELF virtual addresses. Static comparison only. No new windows or gate changes.

## Question and result

Which half of each split survives, and how are the keys chosen? Both callers
discard the lower keys and install the returned 32-byte map. On the observed
paths the outer caller advances past a supplied marker with saturation. The
inner caller keeps the 50 greatest keys once the length exceeds 50. This
distinction matters for sparse histories and at the maximum key.

## Observations

FDE 0x119bce8 covers [0x2d23610,0x2d2561c). It passes r13 as rsi at
0x2d24ed6 and calls 0x2d25620, which restores that argument to r13 at
0x2d25631. Its FDE 0x119bd3c covers [0x2d25620,0x2d275c3).
The verifier fully decodes both FDEs and checks the following paths.

| Map from r13 | Flag / u64 | Outer split site | Inner length guard | Inner split site | Callee |
|---|---|---|---|---|---|
| +0x3e0 | +0 / +8 | 0x2d24598 | 0x2d269ec | 0x2d26f21 | 0x2dd0b50 |
| +0x400 | +0x10 / +0x18 | 0x2d24e00 | 0x2d25c57 | 0x2d261dd | 0x2dd1b80 |

* The flag checks at 0x2d2454f and 0x2d24dc1 skip the corresponding split
  on zero. Otherwise `inc` and `cmovne` select the incremented key when
  nonzero and all ones on wrap. The callee receives its address at rsp+0x120.
  The two cleanup loops call 0x2444fa0 at 0x2d24d96 and 0x2d24ea6.
  The stores starting at 0x2d24da6 and 0x2d24eb6 copy the return buffer
  at rsp+0xc0 to the original map.
* Both inner guards compare the length at map+24 against 51 unsigned.
  The +0x400 path takes five inlined steps and then calls 0x2666c80
  45 times. The +0x3e0 path takes four inlined steps and then calls
  0x2666cd0 46 times. Each inlined step selects the tag-2 ring path
  with stride -40 or calls 0x239a3d0 on the tree. All 100 steps check
  the returned pointer for null. The final key loads at 0x2d261c2 and
  0x2d26f08 read the first word, then pass its copy at rsp+0x90.
* The inner tree paths call 0x24738f0 on map+8, then copy the return buffer
  from rsp at 0x2d26292 and 0x2d2700a. In all four ring cleanup paths, zero
  capacity skips release. Otherwise the call uses map+8, capacity times 40,
  and flags zero via GOT 0x64df4a0, relative destination 0x635de30
  (sdallocx role). The return copy follows release.

## Implementation and comparison

[history.rs](history.rs) uses the repository L1Map, a reverse iterator
adapted from the executed-rows probe and an independent caller model.
Only the reconstructed tests run. A separate object-only build uses
growth.rs. Two compilations per configuration reproduce the callers and
helper comparisons in [compiled.json](compiled.json). The comparison
checks each object RELA against the decoded destination and symbol role.
Only four-byte PC32, PLT32 and GOTPCREL fields are excluded in complete
helper comparisons. Placements depend on the target layout.

| CGUs | Complete helper | Raw | Outside RELA |
|---|---|---|---|
| 6 | 0x2dd0b50 | 1507/1582 | 1506/1506 |
| 8 | 0x2dd1b80 | 1255/1333 | 1253/1253 |
| 6 | 0x2666cd0 | 70/74 | 70/70 |
| 8 | 0x2666c80 | 70/74 | 70/70 |
| 6 and 8 | 0x24738f0 | 135/139 | 135/135 |
| 2 | 0x239a3d0 | 677/693 | 677/677 |
| 2 | 0x2444fa0 | 906/938 | 906/906 |

These seven helper addresses overlap other packets. The reverse iterator
copies share their bytes and destination. The common drop is counted once.
No comparison here adds registry credit.

A two-unit build exposes the borrowed tree iterator as a separate
function pointer. Its 74-byte 0x2666cd0 body still matches and the tail
edge resolves to the matching 693-byte 0x239a3d0. The two panic Locations
agree by content at navigate.rs 546:52 and 166:35. The same build also
reproduces 0x2444fa0 with Locations at 600:48 and 198:39. All seven helper frame
programs match, including terminal padding. Both split functions have
complete 60-byte exception table matches. The tree reverse and dying_next
exception tables agree in all 16 and 20 bytes respectively. The verifier
checks personality and frame addresses separately from their instructions.

The 1,189-byte rank probe emits 50 calls with no inlining of next_back.
The 266-byte marker probe isolates one update. Neither matches the full
8,099-byte or 8,204-byte enclosing FDE respectively. For steps after
the inlined prefix through step 48 the code has the same instruction
widths and fixed opcode bytes. The +0x400 run has 492/731 raw bytes
equal and +0x3e0 has 509/748. Calls and local exit branches are checked
by their individual destinations. Steps 49 and 50 have short branches
only in the probe. No partial run receives a byte window.

## Reproduce

From repository root with Python 3.12, Capstone 5.0.7 and rustc 1.95.0.
The verifier invokes rustc +1.95.0 with --edition=2024 -Copt-level=3
-Coverflow-checks=yes -Awarnings -Clto=thin -Ccodegen-units=2, 6 or 8
--target=x86_64-unknown-linux-gnu --emit=obj. No Cargo dependencies.

```sh
D=research/work-items/RE-009-node115-abci-history-retention
python3 -B "$D/verify.py" >work/retention.log
cmp "$D/offline.log" work/retention.log
rustc +1.95.0 --edition=2024 --test -Awarnings "$D/history.rs" -o work/retention-tests
work/retention-tests --exact tests::last_fifty_sparse_keys tests::markers_and_demotion
(cd "$D" && sha256sum -c MANIFEST.sha256)
```

[offline.log](offline.log) records rejection of 114 independent operand
mutations and the 49- and 51-step alternatives compiled from adjacent ranks.
Tests cover empty and wrapped rings, trees, 49/50/51 rows, sparse keys,
demotion at 31 versus 32, absent markers and u64::MAX.

## Inference and remaining gaps

The policy assumes sorted unique u64 keys and valid map storage. The
32-byte payload and the meaning of the flag and marker remain unknown.
This is a path-level result. Other caller branches, exception paths,
unwind programs and full caller identity stay open. No virtual dispatch was
identified in these slices. With six and eight units the tree reverse helper
is 709 bytes versus 693 at 0x239a3d0. In these configurations 0x1cd0ee0 and 0x2444fa0
also differ, and the map drops 0x2dd7d70 and 0x2e020b0 are unresolved
by the direct symbol lookup. See the history-split-search packet for
a separate build of the latter split chain. Next trace the pre-guard insertion paths at
0x2d25c2d and 0x2d269bd to determine which keys enter the two maps.
