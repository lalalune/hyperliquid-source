# RE-004 #3908: decimal formatter join table and buffer ownership

Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component: assets adapter to the public `alloc` dependency. Base:
`1adeb7f9141e8f00ffc700769619bc631a1c700f`.
No first-party byte credit or acceptance gate is requested.

## Missing proof resolved

The quantity-formatter-handoff packet left the body of `0x5c45d60` outside
scope. The public-source Wave 2 census already identifies this complete
1,049-byte FDE as `alloc::str::join_generic_copy`. The external-slots-link
packet still masks six fields. This packet independently resolves its
five-entry separator dispatch table and removes the four-byte mask at body
+329. It does not claim a newly discovered function or repeat the existing
public-source identity claim.

`join.rs` is an independently authored standard-library adapter. Two fresh
rustc 1.95.0 object builds agree exactly. Its PC32 table relocations establish
the order of separator cases 0, 1, 2, 3 and 4. Case guards identify corresponding
blocks in the archived public-source candidate, **before reading target code**.
A scan of aligned `.rodata` entries finds exactly one table that encodes all
five predicted destinations. No target instruction displacement supplies the
prediction. The inferred displacement is then compared with target `.text`.

| Separator bytes | Target case VA |
| --- | --- |
| 0 | `0x5c45ebb` |
| 1 | `0x5c4601f` |
| 2 | `0x5c45f56` |
| 3 | `0x5c45fb8` |
| 4 | `0x5c45efd` |

The table is `0x944948..0x94495c`: five signed little-endian i32 offsets,
relative to the table base, not to each entry. The load/dispatch sequence is
`lea` at `0x5c45ea6`, `movsxd` at `0x5c45ead`, addition at `0x5c45eb1` and
indirect jump at `0x5c45eb9`. Separator lengths greater than four branch to
the distinct generic path `0x5c46080`; they do not index the table.
The replay checks all direct jump destinations and all five table destinations
against instruction boundaries within the actual FDE `0x5c45d60..0x5c46179`.
Addresses are ELF VAs; section headers supply file offsets. Seed candidates
are empty on the base; actual FDEs, archived compiler records and code are used.

## Ownership and adapter observations

The existing formatter FDE is `0x5c449c0..0x5c44b3f`. Its call at `0x5c44a76`
passes two pointer/length pairs from stack +0x18 and +0x28, count 2 in `edx`,
empty separator length in `r8`, and dangling nonnull separator pointer 1 in
`rcx`. This selects table entry zero. The zero-length separator is never read
on this branch. Names such as "padding" and "joined result" are semantic
interpretations of these byte-grounded operations, not recovered symbols.

The join helper sums lengths with carry checks, tests the signed capacity
bound, allocates an output buffer, and copies the slices into it. An empty
input list returns the three words `[0, 1, 0]`. Its output stores establish
`[capacity, pointer, length]`; the formatter loads those words into `r15`,
`r12`, and `rbp`. Normal return transfers this buffer to the caller. Inputs
remain borrowed: the selected zero-separator path copies their bytes and does
not free them. The join unwind tail conditionally frees its own allocation.

The formatter frees the temporary zero-padding allocation at `0x5c44aa1`,
then passes the joined pointer and length to the sink via `0x64dfa00` at
`0x5c44abf`. It conditionally frees the joined allocation at `0x5c44ad4`,
preserving the sink status in `ebx`. Its landing-pad free is `0x5c44b31`.
All three free calls bind to slot `0x64df4a0`; the replay records the actual
RELATIVE addends. Allocator and sink internals are not re-proven here.

## Reproduce and controls

From any repository root location, with Python capstone/pyelftools and the
pinned rustc 1.95.0 available (measured capstone 5.0.7, pyelftools 0.33):

```sh
python3 research/work-items/RE-004-i3908-assets-ownership-decimal-join/replay.py
```

The script resolves paths from its own location, builds two objects under
ignored `work/`, and checks `observations.json` exactly. No arguments, network,
Cargo dependencies, executable target loading or target execution are needed.
Compiler options are `--edition=2021 -C opt-level=3 -C overflow-checks=yes
--emit=obj`; builds are sequential. The JSON retains original raw instruction
bytes, table bytes, CFG edges, all body/data digests and exact comparison counts.
The published candidate is read from the existing external-slots-link packet,
record 704, whose source/target hashes and extent are checked.

Positive result: **1,029/1,029 unmasked bytes** agree over the whole 1,049-byte
candidate, leaving five four-byte fields masked. Raw equality rises from
1,027 to 1,031 bytes; raw equality includes coincidentally equal masked bytes
and is not a full-body match. The actual new code comparison is four bytes,
plus the independently predicted 20-byte table and five CFG edges. No code
bytes are transplanted; placement is computed only in memory.

Negative controls reject a swapped case pair, a destination shifted one byte
off its boundary, each of 20 single-bit table-byte mutations, each of four
single-bit displacement-byte mutations, and shorter/longer candidate extents.
The snapshot also checks all selected wrapper register/dataflow contracts.

Checks run: `make doctor verify` (including input signatures, imports and
9,654 packet manifests), `make reproduce` (both retained inventories), the
no-argument replay twice, and `git diff --check`. Verbose baseline logs remain
under `work/worker25-doctor-verify.log` and `work/worker25-reproduce.log`.
Full suite/catalogue execution remains with the coordinator.

## Limits and next question

The fresh adapter is **1,056 bytes**, not 1,049: its body hash and unequal
extent remain recorded. Only its table case order is transferred through
explicit guard matching. This does not establish a new whole-function source
build, exhaustive semantic equivalence, or the exact original crate graph.
The existing archived candidate's public-source provenance is inherited;
this packet does not rebuild the original ThinLTO harness. Its five remaining
masked fields are literal/Location references at +102, +109, +947, +954 and
the reserve call at +982. Multiple literal copies preclude unique placement
by text alone. Next: resolve these with independent data/caller witnesses;
retain ambiguity rather than copying the remaining target displacements.

Final overlap check: another fetch attempt returned `Unable to create .git/shallow.lock: File exists` while the original background fetch was still running. The inspected origin/main tip was `1adeb7f91`; no lock was removed and no merge/rebase was attempted. Newer upstream overlap is unverified until that fetch completes.
