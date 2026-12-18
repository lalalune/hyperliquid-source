# RE-006 #3915 · TWAP cancellation for one user

Orderbook, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
MIT. Source base 1cc684b138 and the cancel-all candidate 6d22a9c063.
What do arguments three and four of the side call after book
cancellation select?

## Static evidence

ELF virtual addresses, ends exclusive. Each caller is listed with
its call site. The last two columns identify the ID vector extensions
and the finish call. All three are direct calls in each root.

| Incoming edges | User cancellation FDE | Live and secondary extensions | Finish |
|---|---|---|---|
| 0x50d7de0 at 0x50d7efd and 0x55c7e10 at 0x55c802a | 0x5a1bcb0..0x5a1c20a | 0x5b6dc50 and 0x5b6d2a0 | 0x5a18550 |
| 0x50d7b40 at 0x50d7c7b | 0x5a1c210..0x5a1c76a | 0x5b6dab0 and 0x5b6d750 | 0x5a17dd0 |
| 0x50d7ca0 at 0x50d7dbd and 0x55c7b00 at 0x55c7d1a | 0x5a1c770..0x5a1ccca | 0x5b6dc50 and 0x5b6d2a0 | 0x5a18840 |
| 0x50d7f20 at 0x50d805b | 0x5a1ccd0..0x5a1d22a | 0x5b6dab0 and 0x5b6d750 | 0x5a18190 |

[The caller packet](../RE-006-node115-orderbook-fde-rebuild/README.md)
left the constant 1 unresolved. At 0x55c7d02 EDX is set to 1,
RCX receives the index from RBP and the tracker is state +0x4858.
The sibling at 0x55c8012 uses +0x3ce8. The four roots save RDX and
RCX at rsp+0x50 and +0x58. The two ID extensions share a reference
to the pair. Their comparisons identify an optional market selector.
For example, at 0x5b6dcac a low dword of 1 enables equality with live
row +8, stride 112. At 0x5b6d33e the same test selects secondary
row +24, stride 96. Both include the leading eight-byte ID in the row.
Tree iterators follow the same predicate. The Rust projection covers
valid Option values. Behavior for invalid tags is unspecified.

The roots search tracker +0x18 before +0x38. Each extends the same ID
vector. At +0x4c0 the loop passes one ID, the user and reason word
0x8000000000000001 to finish. The two normal and exceptional cleanup
paths release capacity times eight through slot 0x64df4a0. There is no
heap clear. The next [take](../RE-006-i3915-twap-take/README.md)
at 0x5a10560 or 0x5a10250 prefers secondary entries even though live
IDs were collected first. In an intentionally inconsistent host fixture,
equal IDs in different markets demonstrate that the filter selects IDs
and the removal does not recheck the market. Reachability of this
fixture in native state is unknown.

## Implementation and comparison

[user.rs](user.rs) adapts [cancel-all](../RE-006-i3915-twap-cancel-all/README.md)
and uses the same digest-checked priority-range map. A shared predicate
capturing the optional market yields 1370 bytes. Capturing a market
reference directly in the two filters yielded 1358. Reversing equality
operands preserved the root but left 81 and 80 non-field differences
in the two extension helpers. Comparing the row value on the left fixes
both. The verifier also places their tree and reserve calls. The two
distinct Rust ring search symbols agree completely with the single
0x57f4ac0 after placing memcmp references. No repeat helper credit.

Two stable builds yield 1337 raw-equal bytes per root and all 1370
after placing ten signed PC-relative RELAs with addend -4 and #115
destinations. The verifier checks the memcmp GLOB_DAT, sized release
RELATIVE slot and _Unwind_Resume PLT jump. No text masks. It places
the CIE personality slot, FDE distance, start and LSDA references.
The 32-byte CIE, 84-byte FDE and LSDA agree. The full FDE census also
finds 0x2d34a60 and 0x2d34fc0 equal outside fields. They have different
finish callees and are excluded from this lane.

[windows.json](windows.json) preserves raw differences, symbols,
placements, helper checks, incoming edges and unwind records.
[unplaced.bin](unplaced.bin) holds the compiler body. [bodies.bin](bodies.bin)
concatenates placed bodies in table order. Local finish is 320 versus
750 or 955 bytes. Its external emit boundary and test journal model
the handoff only. Finish, native event schema, allocator, unwind runtime
and whole-ELF identity remain open. No vtable operand in these roots.
No gate change. Next match the status builder handoff inside finish.

Five host tests check layout, both map representations, market exclusion,
missing users, duplicate IDs, selection before removal and heap retention.
Each root has 1370 byte corruptions, ten wrong destinations including
other extensions and finish, and four malformed compiler inputs.
No captured execution.

## Reproduce

Standard library rlib, rustc 1.95.0, edition 2024, opt-level 3, PIC,
overflow checks, 256 codegen units, save-temps and LLVM inline threshold
250. See [offline.log](offline.log) for versions and results.

```sh
d=research/work-items/RE-006-i3915-twap-user-cancel
mkdir -p work
python3 "$d/verify.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Regenerate with `python3 "$d/verify.py" --write --register` and `make catalogue`.
