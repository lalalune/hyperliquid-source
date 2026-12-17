# RE-009: #115 value P under slot 32 `vtg`: the 114-variant arm table and 58 buildable variants

- Component ID: abci (issue #3923), task RE-009. Question: how does the visitor `0x4719570` of the 0xf0-byte value P (descriptor `0x649c858`) send P to the ABCI state root, and which of its variants can be built now? `RE-009-node115-vtg-record-root` stopped at P: records with `Some` or a non-empty `+0xf0` map were excluded, and its Rust model used the empty type `UnmappedP`.
- Target release and full SHA-256: node #115 `artifacts/node/115/hl-node`, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (checked by `verify.py`).
- Source commit: `d5ef335e05e40d50a1392c2eb04581646fe89680` (origin/main when the packet was made).
- Claim status: `verify.py` re-derives these observations from the ELF: the 114 jump-table entries, a static walk of every arm (`arms.tsv`), the words of 64 descriptors, the FDE extents and body digests of 23 functions and 53 instructions. It interprets the target bytes with `tools/x86_115.py` to check the table again (117 dispatch runs), to decode the six item-list helpers, and to build the collector trees of 58 variants, accumulations and whole slot 32 trackers, which must equal an independent model. Inferences: P is a Rust enum with a niche in its first qword (tags 0x14..=0x85 select variants 0..=113, values below 0x14 belong to variant 0x4d's own data), the field kind names, and the "single-variant enum" reading of `0x15b3fd0`. The meaning of the variants is unknown. The binary was not executed.
- Scope included: P create `0x47194f0`, P visit `0x4719570` (all 114 arms), the helpers `0x41af890`, `0x41aed60`, `0x41af100`, `0x41aeea0`, `0x41b0670` and `0x41af2d0`, the node drop's absent path (`0x41c70d0`), the classification of all 62 field descriptors, and the writers of the 15 mapped ones (12 fixed-width, 3 byte strings). Also included: P subtrees for the 58 variants whose fields are all mapped, `Some` records and non-empty `+0xf0` maps under slot 32, a Rust model and tests.
- Scope excluded: the 56 variants with a field whose descriptor is not mapped (47 descriptors, among them the dataful variant `0x4d`, whose single field is P itself through `0x6493f88`/`0x46f4cc0`); the tree arm of the `+0xf0` map (only its ring arm is emulated here; `RE-009-node115-tracker-map-traversal` covers the hand-over order of both arms); captured state, insertion and update rules, checkpoint decoding of slot 32 and the full root. No gate or progress change.

## Reproduce

From the repository root, with Python 3.12.3, Capstone 5.0.7 and Rust 1.95.0:

```
python3 -B research/work-items/RE-009-node115-vtg-p-variants/verify.py
cargo test --offline --locked --manifest-path src/node115-abci/Cargo.toml --test vtg_p_root --test vtg_tracker_root
```

`verify.py` imports `tools/x86_115.py`, `emulate.py` of `RE-009-node115-tracker-map-traversal` and `emulate_vtg.py` of `RE-009-node115-vtg-record-root` (all SHA-256 pinned), Capstone, and `emulate_p.py` and `p_reference.py` from this packet. `p_reference.py` loads `vtg_reference.py` by path (pinned), which loads the BLAKE3, reduction and MessagePack helpers of `RE-009-node115-hash-signature-tracker-root` and runs their six published BLAKE3 vectors. `verify.py` rebuilds `arms.tsv`, `records.json` and `oracle.tsv` and compares them with the committed files (`--write` regenerates them). It takes about 2 seconds. `offline-log.txt` holds the outputs.

## Evidence

**P create** `0x47194f0` (FDE `0x47194f0..0x4719565`) allocates 0xea0 bytes (`0x47194f4 mov edi, 0xea0`), writes the absent word `0x8000000000000001` into 156 children (six per loop pass) and stores capacity and length 0x9c (`0x471953d`, `0x4719548`).

**Dispatch.** `0x4719570` (FDE `0x4719570..0x471aa4a`) loads the qword at `+0` (`0x471957a`), subtracts 0x14 and keeps 0x4d when the subtraction borrows (`0x4719581 mov edx, 0x4d`, `0x4719586 cmovae rdx, rcx`). It jumps through the signed dword table at `0x7d972c` (`0x4719594`, `0x471959b`). The first 114 entries are distinct and land in the function; entry 114 points to `0x472e36d`, outside it.

**Arms.** `verify.py` walks every arm symbolically (`lea`, `mov` to the stack, `add`, direct `jmp` into shared tails) up to the helper call, which is always followed by `add rsp, 0xe8; ret`. Every arm:

- stores its own jump-table index at `[rsp+8]`: the discriminant equals the variant index for all 114 arms;
- builds a list of three-word items at `[rsp+0x10]`: child index, pointer into P, field descriptor;
- ends the list with the item (0x9b, `rsp+8`, `0x648f680`). `0x648f680` has size 8, align 8, visit `0x14199b0` and create `0x14196d0`, so child 155 receives LE64(variant index);
- calls the helper for its item count: `0x41af890` (one item, the four unit variants 0x12, 0x28, 0x4f and 0x71), `0x41aed60` (two items, 80 arms), `0x41af100` (three, 21), `0x41aeea0` (four, 7), `0x41b0670` (five, variant 0x50) or `0x41af2d0` (nine, variant 0x5a).

The 155 fields use children 0..=0x9a once each, in variant order and then list order. Most fields start at `+8`; the other offsets go up to `+0x78`. Variant 0x4d's only field is P itself (`+0`, descriptor `0x6493f88`, size 0xf0). The dispatch runs confirm it: tags 0, 1, 0x13 and 0x61 all reach the arm of variant 0x4d. `arms.tsv` lists all 114 rows: variant, arm address, discriminant, helper, item count, and per field the child, offset, descriptor, kind and width.

**Helper `0x41aed60`** (FDE `0x41aed60..0x41aee9a`). `rdi` is the node, `rsi` two items. It returns 1 for a leaf node (`0x41aed7e`), 4 when the first pointer is null (`0x41aed8d`) and 2 when the first child index is not below the child count `[rdi+0x10]` (`0x41aed9f`). If that child is absent (`0x41aedd3`), it calls the descriptor's create (`+0x20`, `0x41aede1`) into a stack temporary, drops the old child with `0x41c70d0` (which returns at once for an absent node, `0x41c70ec`), and stores the temporary. It then calls the visit (`+0x18`, `0x41aee06`) and returns any result other than 4 (`0x41aee0b`). The second item follows the same steps (`0x41aee11`, `0x41aee1b`); its visit result is returned (`0x41aee6e`).

**All six helpers** run on their own bytes with recording descriptors whose create and visit are interpreter hooks. Each visits exactly its item count (1, 2, 3, 4, 5, 9) when offered twelve items, in list order, creating only absent children. Each returns 1 on a leaf node before any call. At item j, a null pointer returns 4 and a child index out of range returns 2, after the items before j; a visit result of 3 at item j stops there and returns 3.

**Field kinds.** Each descriptor's visit and create, with six-byte thunks followed through their relocated slots:

| Kind | Descriptors | Visit, create | Bytes in the child |
|---|---|---|---|
| u8 | `0x648f608` | `0x1419d40`, `0x14193f0` | the byte (`0x1419d45`, `0x1419d6b`) |
| u64 | `0x648f748`, `0x648f720`, `0x64939b0` | `0x14199b0`, `0x14196d0` | LE64 |
| raw8 | `0x648f928` | `0x141b3c0`, `0x141a020` | the eight stored bytes (`0x141b3c5`, `0x141b3ec`) |
| raw4 | `0x648f978` | `0x1419c90`, `0x1419a60` | the four stored bytes (`0x1419c95`, `0x1419cba`) |
| addr20 | `0x648f6f8`, `0x6493a68`, `0x6493e48`, `0x6493e98`, `0x648f900` | `0x141b9b0`, `0x141a020` | twenty bytes |
| tagged4 | `0x6493ec0` | `0x15b3fd0`, `0x15b3f80` | branch of two: [0] the four bytes (`0x141bd00`), [1] LE64(0) |
| string | `0x648f6a8`, `0x648f888`, `0x6494118` | `0x459c980`, `0x141a020` | LE64(length), then the bytes |

The four leaf constructors `0x14193f0`, `0x14196d0`, `0x141a020` and `0x1419a60` are one body after normalization (100 instructions). `0x15b3f80` allocates two absent children (`0x15b3f84 mov edi, 0x30`). `0x15b3fd0` stores 0 at `[rsp+8]` (`0x15b3fe5`) and appends it through `0x14199b0` into child 1 (`0x15b4086`). `0x459c980` returns 0 unless the node is a leaf (`0x459c982`); it passes the pointer `+8` and length `+0x10` of the 0x18-byte field (`0x459c98c`, `0x459c990`) to the string writer `0x141a8c0` (`0x459c997`), which stores the length as a qword (`0x141a8c9`, `0x141a8e8`) and copies the bytes with `memcpy` (`0x141a90d`), the writer of the slot 32 name. The three string descriptors share the drop `0x46ec7c0`. The other 47 descriptors are not mapped.

**Mapped variants.** 58 variants have only mapped fields or none: 0x01, 0x03, 0x04, 0x05, 0x09, 0x0b, 0x0d, 0x0f, 0x12, 0x17, 0x18, 0x19, 0x1b, 0x1c, 0x1d, 0x1f, 0x21, 0x25, 0x28, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f, 0x30, 0x31, 0x32, 0x33, 0x35, 0x37, 0x38, 0x39, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f, 0x45, 0x49, 0x4a, 0x4c, 0x4e, 0x4f, 0x51, 0x53, 0x55, 0x58, 0x5b, 0x5f, 0x61, 0x62, 0x67, 0x69, 0x6c, 0x6f, 0x70, 0x71.

**Resulting subtree.** A P node is a branch of 156 children. Visiting a value of variant v appends each field's bytes to the field's child (creating it at first use) and LE64(v) to child 155. Every P visited into the same node accumulates there in visit order. Under slot 32, a `Some` record visits P into child 0 of the record's Option node and appends LE64(0) to child 1; a `None` record appends LE64(1). A record's `+0xf0` map sends every key P into child 0 of its node, every value through `0x534b640` into child 1, and LE64(entry count) into child 2.

**Emulation** (`emulate_p.py`). `PCollector` extends `emulate_vtg.Collector` and adds P create, P visit, the helpers, the node drop, the map value create `0x534b5f0` and the visit and create entries of the mapped descriptors to the functions that run on their own bytes. The model takes typed values; `p_reference.p_bytes` encodes them as images (tag qword 0x14 + variant, fields at their offsets, string bytes on the interpreter heap behind a capacity, pointer, length triple).

- Dispatch: 117 runs (113 niche tags and four tags for variant 0x4d) with the helpers hooked. Each captured list equals `arms.tsv`, including the discriminant read through the item pointer.
- Single values: each of the 58 variants with two filler patterns for the unread bytes (116 runs), and 5 accumulations of two to five values in one node, among them repeated variants, a unit variant, the tagged kind and an empty string.
- Slot 32 from `0x57c0c70`: 6 trackers, each with a ring and a tree records map (12 runs). They hold one to four records with `Some` and `None` mixed, and `+0xf0` maps (ring arm) with up to two entries whose sets hold up to three keys; one tracker uses string variants as values and keys.

Every tree read back equals `p_reference.py`. All allocations are freed or reachable from the tree.

**Controls.**

- Result codes: P visit on a leaf → 1; variant 0x09 on a three-child node → 2; unit variant 0x12 on a node with zero or ten children → 2.
- Variant 0x00 (descriptor `0x6493bc8`, not mapped) halts at the first indirect call the interpreter does not model, its create.
- Byte mutations: the discriminant immediate of variant 0x01 at `0x4719f25` (1 → 2) changes only child 155. The child immediate of variant 0x09 at `0x4719e20` (9 → 10) changes children 9 and 10. Neither tree equals the model.

## Implementation and comparison

- `src/node115-abci/src/abci_hash/vtg_tracker.rs`: `UnmappedP` is replaced by `VtgP` (variant index and field bytes, checked against `P_VARIANTS`; a `Bytes` field takes any length and is written with its LE64 length), `PFieldKind`, `P_VARIANTS` (first child and field kinds of all 114 variants, generated from `arms.tsv`), `VtgPError` and `reduce_p_values`. `VtgRecord` now holds `Option<VtgP>` and `Vec<(VtgP, VtgEntryValue)>`; `reduce_vtg_tracker` visits them. Records with `None` and no entries reduce as before, and `tests/vtg_tracker_root.rs` still passes.
- `src/node115-abci/tests/vtg_p_root.rs` checks `P_VARIANTS` against `arms.tsv` (children, kinds, widths, item counts, discriminants). It also checks the 63 `p` rows and 6 `slot32` rows of `oracle.tsv` (preimage and BLAKE3) and five rejections: variant 114, the dataful variant, an unmapped field, a wrong field count and a wrong width (byte strings of length 0 and 300 are accepted). Controls require changed roots for the same bytes under another variant, one changed byte, two strings split differently in one child, swapped visit order, and `Some` against `None` against the same P as a map key.

## Results and limitations

- `verify.py` passes: 114 arms, 155 fields and 62 field descriptors (15 mapped, 47 not), 23 functions, 53 instructions, 117 dispatch runs, 6 helpers, 121 P runs, 12 slot 32 runs, 4 result-code controls, the unmapped-variant stop, 2 mutations and 69 oracle lines. `cargo test`: see `offline-log.txt`.
- 56 of 114 variants cannot be built yet. Those with the most fields behind one unmapped descriptor: `0x6491530` (size 0x10, visit `0x4512ff0`; 10 fields), `0x6493ee8` (size 0x18, visit `0x4514570`; the only blocker of variants 0x40..=0x44), `0x648f7c0` (size 0x18, visit `0x4513670`) and `0x6493d08` (size 0x20, visit `0x451d0a0`; variants 0x13..=0x15).
- The inputs are synthetic images, not captured `vtg` state, so no production root is claimed. The reducer and BLAKE3 are not emulated; roots use the reduction rule of `RE-009-node115-hash-signature-tracker-root`.
- Next: decode the two-item helper `0x41ae280` that the Option-shaped visitors `0x4512ff0` (`0x6491530`: dword tag 1 selects the field at `+8`, descriptor `0x648e698`), `0x4514570` (`0x6493ee8`: capacity word `0x8000000000000000` is `None`, payload descriptor `0x648ec60`) and `0x4514170` (`0x6493d58`) call with a pointer list, a count and a discriminant pointer (`.rodata` `0x459280` = 1, `0x459348` = 0). With the payload descriptors it unblocks variants 0x29, 0x40..=0x44 and 0x1a.
