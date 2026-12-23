# RE-004 #3908 · How does BOLE scale the two balance pairs?

Assets, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 49fa6600b0. This independently compiled Rust comparison extends
[the BOLE user reply](../RE-004-bole-user-reply-115/) through the two
searches and unsigned division. Only the 485-byte main body is submitted
for assets coverage. No gate change.

## Observations

ELF .text VA [0x46df170,0x46df355), file [0x46de170,0x46de355),
FDE 0xef730c, CIE 0xca6ed8. Within the caller starting at 0x38e5d00,
0x38e61cc copies 32 bytes in two chunks. The call at 0x38e6214 passes
output at rsp+0x20, copy at rsp+0xe0 and three pointers at rsp+8.
The callee loads the first two pointers and twice reads the key through
the second. It uses a map at state+0x58. Both halves use tree search
0x35bf460 for the high-bit-only sentinel, deque search 0x4556410 otherwise.
The tree value stride is 176 bytes. Deque rows have an eight-byte key
followed by 176 bytes, with a post-search length check and wrap correction.

On hits, 0x46df232 and 0x46df2f4 multiply input words 1 and 3 by the
respective record words at +0x58 and +0x78. Each unsigned 128-bit product
is divided by 100000000000000, even if the high word fails the strict
less-than test against this divisor. The test means the quotient fits in
64 bits. A miss skips division and clears that half's tag. The six output
words are two triples of tag, original word (0 or 2), and quotient low
word. The caller tests bit zero at 0x38e6232 and 0x38e6242 and clears both
payload words for a false tag.

## Interpretation

`halves.rs` uses the repository L1Map, four input words and two
independently tagged results. Cell models the observed key reload without
assuming a write. MaybeUninit permits an unspecified quotient on misses.
Neither the source types, container invariants at all callers, names of
the two factors nor an original compiler configuration are established.
The observed call supplies the BOLE attribution. The third pointer has
no effect within this extent.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0, Capstone,
pyelftools and binutils, run

```sh
p=research/work-items/RE-004-bole-halves-115
bash "$p/replay.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x46df170 --stop-address=0x46df355 artifacts/node/115/hl-node
```

Only Rust test code is executed. The standalone source uses std and
`src/node115-base/src/l1_map.rs`. replay.sh records versions and hashes,
builds twice per import limit and verifies bodies.bin and census.json.
Initial generation used `bash "$p/replay.sh" --generate`. Registration uses
`python3 -B "$p/census.py"` followed by `make catalogue`.

## Comparison and limits

At LLVM import limit 30 the STT_FUNC matches 461/485 bytes raw, all
461 nonrelocation bytes, and 485/485 after placing the following four-byte
fields (addend -4). It is unique among 54 equal-size .text FDEs.

| Offsets | Relocation | Target |
| --- | --- | --- |
| 0x6b, 0x12b | R_X86_64_PLT32 | search_tree 0x35bf460, 146/146 raw |
| 0x8f, 0x14f | R_X86_64_PLT32 | binary_search_by 0x4556410, 308/308 raw |
| 0xe7, 0x1a9 | R_X86_64_GOTPCREL | slot 0x64dfaf8, RELATIVE to 0x63efec0, linked __udivti3 190/190 raw |

Three deque FDEs match raw. The calls select one. The main and both
search CIEs agree and FDE instructions agree after header placement
and four extra trailing object DW_CFA_nop bytes in main and deque.
None has an LSDA. No other static data or vtable references in main.
Division unwind and the entire enclosing caller remain outside this
comparison. No claim of whole-component or linked ELF identity.

Import limit 90 removes both tree calls and produces 654 bytes, retained
as a negative in census.json. The verifier rejects 939 individual byte
changes over main and searches plus six shifted destinations. Seven
focused Rust tests cover layout, empty maps, ring wrap, multi-level tree
hits and misses, zero, maximum and exact overflow, alongside three map
tests. Next compare the caller's output packing and cleanup paths.

## Independent placement from the #3918 callers

Run the original replay above and then check the placed body from the
repository root.

```sh
python3 -B "$p/placement.py"
cmp -n 485 -i 0x46de170:0 artifacts/node/115/hl-node "$p/placed.bin"
```

[placement.py](placement.py) blanks the complete 485-byte function in the
digest-checked image before selecting any operands. Both FDEs starting at
0x296a390 and 0x2a40cc0 call the same tree and ring pair. The 0x0811
position callback at 0x38e5d00 and the 0x0812 reserve callback at
0x38e64b0 independently select the same ring specialization. The latter
also provides two calls to the division slot. [placement.log](placement.log)
records the disjoint witnesses decoded from each FDE start.

The binding hypothesis is that these balance lookups share that helper
pair and the reserve callback's unsigned division routine. The script
predicts all six four-byte fields using the unplaced Rust body before
reading the original function back. It then checks all three helper
bodies against the original compiler evidence, the RELATIVE slot and all
six RELAs. The four swapped search calls and two shifted slots fail.

[placed.bin](placed.bin) agrees on 485/485 bytes with no masks. The
registration script retains the earlier 461/485 row as its prior
candidate, including the original evidence path and hashes. The rejected
654-byte build stays in census.json. This replaces one assets comparison
and adds no helper, EVM or whole-link credit.
