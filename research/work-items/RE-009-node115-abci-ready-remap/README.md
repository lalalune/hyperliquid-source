# RE-009 #3923 · Which lookup failures remove a live ready-row entry?

ABCI, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 44136e308d. Static ELF virtual addresses. This follows the
[live timer drains](../RE-009-node115-abci-ready-drain/README.md)
into the conversion preceding the [first map](../RE-009-node115-abci-ready-map/README.md).

## Observations

The four callbacks select two different quorum functions. All four pass
a registry and a pointer to a copy of registry +88 at input offsets
72 and 80, then hand the resulting vector to 0x2dafd30.

| Callback FDE start | Query | Call to 0x2357040 | Call to 0x2dafd30 |
|---|---|---|---|
| 0x24a8510 | 0x28ae260 | 0x24a89a8 | 0x24a89bf |
| 0x24a7ef0 | 0x28ae690 | 0x24a8388 | 0x24a839f |
| 0x239c8a0 | 0x28ae260 | 0x239ceaf | 0x239cec6 |
| 0x239b320 | 0x28ae690 | 0x239b92f | 0x239b946 |

[compiled.json](compiled.json) gives FDEs, caller anchors, loop instructions,
all native references and object fields. In [0x2357040,0x2357a05) the
lookup calls at 0x23571e6 and 0x23575af use RBX, loaded through
0x64e5068. The tight deque loop calls through that slot at 0x23576c2.
The RELATIVE addend selects the [staking query](../RE-005-node115-l1map-two-level-contains/README.md)
at 0x36ca940. Its outer miss at 0x36caa1f writes tag 155 and clears
the word at +8. Inner miss 0x36cab6a writes 152. The hit writes
20 bytes at +2 and tag 418 at 0x36cab5c.

Each site tests the u16 at rsp+144 for exactly 418. Otherwise it
passes the result slot to 0x277e390. Both miss tags index table
0x5f57d8 at tag minus 61 and reach the pop/pop/pop/ret at 0x277e54a.
Neither invokes an allocator or a payload destructor.

* At 0x23571f7 the first search retries at 0x2357080. Exhaustion before
  the first hit writes (0,8,0) at 0x2357880 or 0x23578a1.
* At 0x23575c9 the general loop retries via 0x2357470 or 0x23573ba.
  At 0x23576dc the deque loop subtracts one from the remaining count
  with add -1. Carry returns to 0x2357610. Zero falls through to cleanup.
* The first hit requests 384 bytes at 0x23572dc and sets capacity four
  and length one. Subsequent hits use the 96-byte stride and reserve
  one more row at 0x23577f1 only on reaching capacity.

The registry word is inferred to be the snapshot epoch. Missing snapshots
therefore yield an empty vector if the registry stays unchanged. A missing
key skips that input alone. This happens before the last-value deduplication
of addresses. The ready vector drain tests the resulting map length.

## Implementation and comparison

[remap.rs](remap.rs) independently models a consuming ring/tree iterator
and filter_map. The allocator, code enum and opaque error wrapper come
from the MIT RE-009-node115-abci-executed-rows probe. Lookup and the
destructor boundary are external here. The second build uses the locked
[error model](../RE-001-i3925-vaults-error-drop/README.md) and
[outlined variant](../RE-004-deploy-drop-115/README.md) in a separate
static library. Both profiles use a 120-byte error as suggested by the
staking query. The E0 filler, opaque value words and domain names are
assumptions. The same cleanup shape also occurs with a 112-byte model.

| Complete FDE and STT_FUNC | Raw | Equal outside object RELA | Fields |
|---|---:|---:|---:|
| 0x2357040 collector | 1581/2501 | 1570/2409 | 23 |
| 0x277e390 error | 703/755 | 691/691 | 16 |
| 0x277e780 I/O error | 186/206 | 186/186 | 5 |
| 0x27831e0 nested enum | 210/226 | 210/210 | 4 |
| 0x2780300 nested variant | 66/74 | 66/66 | 2 |

Two builds per profile agree. Zero raw-equal, four relocation-qualified,
one unmatched. Only actual four-byte PC32, PLT32 or GOTPCREL fields
are excluded. The cleanup comparison checks all 225 table entries,
symbol-to-callee edges, sized free slot 0x64df4a0, unwind import
0x63f0a50 and full bytes after placement. It compares CIE with normalized
personality reference, CFI allowing four trailing nop bytes on 0x27831e0,
and LSDA presence and bytes. Removing the V34 address reference gives
842 bytes. All 1,261 individual low-bit changes and redirects from
152 or 155 to 62 fail. Shared helper evidence only. No duplicate
registration, first-party credit or gate change.

The collector object reserves 0x3a8 stack bytes versus 0x338. Three
operand offsets move from 670, 1054 and 1086 to 690, 1070 and 1102.
The masked count is diagnostic only. The verifier tracks individual byte
origins through the straight-line first and subsequent success copies
to their stack staging areas. In each case the first 20 bytes come
from result +2 and the last 72 from the saved value. Padding at 20..24
is excluded. Changing either copy source or any of the three tag tests
fails. Input traversal, all paths to these stack slots, collector unwind,
indirect vtable targets in unrelated error arms and whole-program linking
remain open. Next isolate the first-hit temporary and the lifetime of
the result slot across the first allocation.

## Reproduce

Repository root, Linux x86-64, Python 3.12.3, Capstone 5.0.7, pyelftools,
GNU ar and rustc 1.95.0. [offline.log](offline.log) records invocations
and output. ThinLTO, checked overflow, opt-level 3, six CGUs for the
collector and sixteen for the static library, four Cargo jobs with
CFLAGS=-g0 and the vendored lock. The initial run added --write.
No captured artifact or compiled probe runs.

```sh
D=research/work-items/RE-009-node115-abci-ready-remap
(cd "$D" && sha256sum -c MANIFEST.sha256)
python3 -B "$D/verify.py" --target artifacts/node/115/hl-node >work/replay21.log
cmp "$D/offline.log" work/replay21.log
python3 -B -m unittest tests.test_staking_snapshot_members115
make verify catalogue-check
```
