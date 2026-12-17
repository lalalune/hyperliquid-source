# RE-006 #3915: owned order-kind name constructor

Component: orderbook. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `64564708b`; precommit fetched main: `ee38fbde8`.
Independently authored MIT Rust plus complete static helper/dispatch comparison.
No captured target execution or emulation. No gate or raw-byte identity claim.

## Gap resolved and overlap

The removed-order result builder calls `0x4497070` through slot `0x64e5a58`.
This helper creates the fourth owned byte buffer in the recursive 0xa8-byte
result. It does not borrow the input order's storage or return a static string.
Every supported tag requests a fresh allocation, writes all bytes, and returns
capacity/pointer/length. The unused incoming RDX payload is never read.

Earlier exchange `perp-description` and `perp-stored-description` packets
establish ordinary names and the first six table entries, respectively. A final
source-level overlap check also found **all 11 labels already implemented** in
`src/exchange/src/spot_status.rs::SpotOrderKind::name`, and documented in
`RE-010-node115-exchange-spot-description`. That source returns a borrowed
`&'static str`; its caller replay uses allocation/name contracts. **No new name
or discriminant discovery is claimed.** The distinct increment here is the full
owned-allocation constructor and its source-built 133-instruction CFG comparison,
including allocation failure arms and original caller ownership transition.
The existing name table is useful corroboration, not additional coverage credit.

All-branch history was checked, including worker 21's preserved recursive
callback/destructor commit `9e08e82ff`. That commit and foundation vector-drop
matches already cover the destructor alternatives considered initially.
The two ring searches are also covered by `book-peer-wrapped-lookups`.
Neither prior worker-21 code nor those helpers is reimplemented here.
Latest-main registry searches for the helper's hex/decimal address found no
registered comparison; fetched-main changed paths introduced no overlap.
The seed catalogue has no inferred address seeds. Scope is only this new packet.

## Original evidence

Coordinates are ELF virtual addresses, mapped through section records to file
bytes. Complete FDE **`0x4497070..0x4497300` (656 bytes)** is decoded from its
start: 133 instructions, 21 direct branches, no local LSDA. FDE/CIE coordinates,
original bytes and trailing-space-free Capstone output are in `records.json`.
All instructions are reached by the comparison, including seven distinct
allocation-error blocks. No whole-text incoming-xref completeness is claimed.

The 44-byte relative jump table at `0x7cf5b0` maps indices 0..10 as follows:

| Tag | Name | Length |
| --- | --- | --- |
| 0 | Limit | 5 |
| 1 | Market | 6 |
| 2 | Take Profit Market | 18 |
| 3 | Take Profit Limit | 17 |
| 4 | Stop Market | 11 |
| 5 | Stop Limit | 10 |
| 6 | Vault Close | 11 |
| 7 | Spot Dust Conversion | 20 |
| 8 | Borrow Liquidation | 18 |
| 9 | Twap Slice | 10 |
| 10 | Trailing Stop Market | 20 |

The dispatch has no bounds check. Valid discriminants 0..10 are a precondition;
invalid enum values are never instantiated in tests. A neighboring table starts
at `0x7cf5dc` (referenced by the following helper at `0x4497317`); no claim is
made for out-of-domain dispatch. Names in the Rust enum are descriptive labels,
not recovered private type names.

Each arm loads its length into R14D and EDI, calls allocator slot `0x64df480`,
and checks RAX for null. The nonnull path initializes exactly that many bytes.
Some qword/dword stores overlap; replay tracks byte coverage and bounds, so an
uninitialized tail cannot silently pass. Five arms load 16-byte constants from
`0x7d288d`, `0x7d289f`, `0x7d28b0`, `0x7d28c4`, `0x7d28d6`, with remaining
bytes supplied by immediate stores. On success `0x449727a..0x4497285` writes
`(length, pointer, length)` and returns the output pointer. Null paths pass
alignment 1 and the arm's length to slot `0x64df498`. The error handler is
assumed nonreturning; its implementation is outside this comparison.

Builder FDE `0x58eb380..0x58eb9c4` supplies the kind and payload from order
`+0x68/+0x70`. Call `0x58eb6ff` writes the string triple at `rsp+0x20`.
`0x58eb7a4..0x58eb7b6` moves it into result `+0x48/+0x50/+0x58`.
Its own unwind selects pad `0x58eb947`, which does not free an unreturned name.
A later bounds-error call `0x58eb8ed` instead selects `0x58eb95b`: capacity at
`rsp+0x20` guards release of pointer `rsp+0x28` through slot `0x64df4a0`, before
vector cleanup. Both decoded calls are checked against complete half-open LSDA
ranges. Caller bytes, FDE digest and relocation records are retained. This is
allocation ownership, not rollback of earlier unlink/event publication.

## Rust comparison and replay

From repository root, offline:

```sh
python3 -B research/work-items/RE-006-i3915-orderbook-ownership-kind-name/replay.py
(cd research/work-items/RE-006-i3915-orderbook-ownership-kind-name && sha256sum -c MANIFEST.sha256)
```

Default replay never rewrites tracked files. Temporary builds go under ignored
`work/` and are removed. `--capture` is explicit authoring mode. Only independently
authored test executables run. No Cargo graph or external Rust crates are needed.
Compiler: rustc 1.95.0, edition 2021, opt-level 3, panic=unwind; tests opt-level 2.
Builds are sequential. Python/Capstone versions and support hashes are recorded.
Initial inspection used GNU objdump 2.42. Target authentication precedes parsing.

Two fresh object builds are identical. The rebuilt function is **652 bytes**,
so raw byte identity is explicitly false. The comparator constructs a bijection
between all **133/133 instructions** and checks branch destinations through that
mapping, including every jump-table entry. Direct branch encodings/distances and
block order are normalized; all other instruction bytes must match except genuine
four-byte ELF relocation fields. The 24 source relocation kinds/addends and their
roles are checked: one table reference, 11 allocation calls, seven error calls,
and five constant loads. All 80 loaded constant bytes match; immediate string
bytes remain unmasked. The table comparison is tag-to-block equivalence, not raw
relative-offset equality. External allocator/error slots are recorded but their
bodies are not claimed equivalent. Rust's allocation marker is explicitly empty
in the comparison object; the object is never linked for execution. Tests use
System allocation without this marker override.

The Rust test compares all 11 names against strings independently recovered from
target stores, checks exact capacities and lengths, distinct simultaneous buffers,
and mutation/drop independence. Controls reject 133 individual compiled opcode
mutations, all 24 changed relocation kinds, all 11 shifted dispatch entries, and
an actually compiled same-length wrong-name mutant. These are comparator controls,
not target runtime tests or arbitrary-corruption behavior claims.

`checks.txt` retains actual successful replay output. `make doctor verify` passed
before authoring (10,044 manifests / 72,853 entries); `make reproduce` passed for
node and visor inventories because this work interprets string data. Verbose logs
are in `work/round7-21/`. An initial comparison rejected the incorrectly named
error-symbol contract (`handle_alloc_error`); inspection established the compiler
symbol is `alloc::raw_vec::handle_error`, and the corrected role check passes.
Final `make doctor verify` also passed (10,045 manifests / 72,859 entries);
`final-doctor-verify.status` records successful command completion.
Full suite/catalogue are coordinator-owned. No shared registration or gate edits.

## Remaining gaps

The semantic/CFG comparison depends on valid enum discriminants, disjoint output
storage, SysV register preservation and the allocator/error contracts. It does
not establish original private type identity, whole-ELF identity, allocator body
identity, allocation-failure runtime behavior or full builder equivalence.
Next concrete question: reconstruct the mapped-order builder `0x58eeb20` and
compare its field publication/cleanup against the removed-order builder.
