# RE-001 #3906 · Vector cleanup with a byte buffer before a map

Foundation, rust-alloc, Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference cd19f721ed. Can one specialization family account for
the two release calls and the alternative tree cursor in the
remaining two nested row cleanups? This MIT probe adapts the
foundation nested-row-cleanup harness and json-vault-rows CFI check.

## Evidence

Original ELF VAs. The replay scans direct calls in all 422 FDEs
starting in [0x372eed0, 0x377cfe0). Outside callers are unenumerated.

| Complete FDE | Caller sites | Outer stride | Raw equal |
|---|---|---:|---:|
| 0x3da69e0..0x3da6b44 | 0x375580d, 0x3767357 | 104 | 332/356 |
| 0x3da6b50..0x3da6cc4 | 0x3742a76, 0x375db99, 0x3778f82 | 72 | 348/372 |

Both functions skip the loop when the count at +16 is zero.
In the first, a capacity at row +24 controls the first buffer
release at +0x82. The field at +48 selects a tree on negation
overflow or a ring with stride 32. The ring release at +0xf0
and the first release use the same slot 0x64df4a0 resolving to
0x635de30. The alternative step at +0x116 calls 0x3905a40.

The second loads the first capacity at row +8. Its release at
+0x89 precedes a test of the word at row +32. The ring size
scales by 40 at +0xea and +0xee. Release at +0xf4 uses the
same slot. The tree step at +0x126 calls 0x39077c0. In both
functions the landing path drops remaining rows and resumes
through 0x63f0a50. The double-panic path uses 0x64df4c0.

## Implementation and comparison

The harness uses String as a layout model for the first buffer
and VecDeque or BTreeMap for the second field. The two callers of
0x3da6b50 at 0x3742a76 and 0x375db99 are the previously compared
MessagePack and JSON margin-table visitors. This supports a shared
cleanup layout. Neither the buffer's encoding nor exact key and
value types follow from these drops.

Two clean rustc 1.95.0 builds reproduce two distinct complete
STT_FUNC bodies. Neither is raw-equal. Both qualify with 680/728
raw bytes and 680/680 outside twelve PLT32 or GOTPCREL fields of
four bytes with addend -4. [census.json](census.json) records each
binding and raw delta. [offline.log](offline.log) includes both
runs. Both LSDAs agree for 28 bytes. CIE personality, CIE pointer,
PC and LSDA address are checked separately from CFI. For 0x3da6b50
the object FDE has four extra trailing DW_CFA_nop bytes, 88 vs 84.
The replay rejects shifts, opcode flips, each changed displacement
and substitution of the other valid tree cursor.

The LLVM inliner settings are probe choices. Default release
gives 950 and 998 bytes. Setting only the instruction cost to
7 yields two 116-byte bodies. Raising the threshold to 325
with cost 7 gives the two matches. [controls.log](controls.log)
keeps the failed lengths and hashes.

## Reproduce

Linux x86-64, rustc 1.95.0, LLVM 22.1.2, Python 3.12 with assertions,
Capstone 5, pyelftools and GNU c++filt. Use fresh output paths from
the root. Locked offline release, ThinLTO, overflow checks, v0
symbols and 16 codegen units. Static analysis only.

```sh
p=research/work-items/RE-001-node115-foundation-named-row-cleanup
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
for i in 1 2; do bash "$p/build.sh" "work/named28-$i"; done
python3 -B "$p/compare.py" work/named28-{1,2} >work/named-repeat28.log
cmp "$p/offline.log" work/named-repeat28.log
for i in default cost; do bash "$p/build.sh" "work/ntest28-$i" "$i"; done
python3 -B "$p/control.py" work/ntest28-{default,cost} >work/named-control28.log
cmp "$p/controls.log" work/named-control28.log
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
python3 tools/byte_window_overlaps.py
```

Initial capture used compare.py --write. Registration uses census.py
--register followed by make catalogue.

## Remaining gaps

The row drops at 0x3d950f0 and 0x3d846c0 agree outside their
own fields with 175/187 and 191/203 raw bytes. No additional
credit or recursive binding claim. The cursor at 0x3905a40
agrees on only 141/938 raw bytes and the candidate for 0x39077c0
spans 958 vs 938. Next compare iterator branch order. The
allocator, panic implementation, data, vtables, exact compiler
options and linked identity remain open. No gate change.
