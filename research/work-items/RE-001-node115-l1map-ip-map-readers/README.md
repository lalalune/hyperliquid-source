# MessagePack readers of the two maps keyed by an IP address and of the spot range map, second copies

- Component: foundation; dependencies: none. Part of #3906.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `51a2a79f8b`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 7 complete functions of the node (5,022 bytes, 4,685 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet, all from one build. The source is independent code; type and function names in it are descriptive.

| Node function | Bytes | Method | Row source | Rows (model) |
| --- | ---: | --- | --- | --- |
| `0x5996930` | 517 | `visit_seq` | rmp-serde `SeqAccess` | `NodeIp`, `u64` (16 bytes) |
| `0x59c6ff0` | 579 | `visit_seq` | serde `SeqDeserializer` over bytes | the same |
| `0x59825e0` | 763 | `visit_map` | rmp-serde `MapAccess` | the same |
| `0x59c13f0` | 705 | `visit_seq` | rmp-serde `SeqAccess` | `Ipv4Addr`, `FirewallEntry` (40 bytes) |
| `0x5995f20` | 743 | `visit_seq` | serde `SeqDeserializer` over bytes | the same |
| `0x5977f50` | 964 | `visit_map` | rmp-serde `MapAccess` | the same |
| `0x59bff80` | 751 | `visit_seq` | serde `SeqDeserializer` over bytes | `Spot`, `Option<Range>` (40 bytes) |

Registered here: `0x59825e0`, `0x59c13f0`, `0x5995f20` and `0x5977f50` (3,175 bytes). Three were registered from other packets while this one was in review: `0x59bff80` from [seq-user-range](../RE-001-node115-l1map-seq-user-range/README.md), `0x5996930` and `0x59c6ff0` from [RE-001-node115-l1map-rmp-visitors-node-ip](../RE-001-node115-l1map-rmp-visitors-node-ip/README.md). They stay in the comparison as second sources for the same bytes, without a window.

## Observations

- Each function takes room for the hinted number of rows, at most 1 MiB (0x10000 rows of 16 bytes, 0x6666 rows of 40 bytes), reads row by row, grows the vector through a slot, and gives the vector to `from_unique_rows` (`0x4dacc40`, `0x4daca80`, `0x4db2f80`). Its `None` becomes the error "duplicate key".
- The buffer pointer and the row count stay in registers or stack slots over the call of the element reader. The pointer is read again only after the vector has grown. In the last map the count is read again for each row.
- The vector is copied to a second stack place before `from_unique_rows` is called.
- An earlier packet ([vote-actions](../RE-001-node115-l1map-rmp-visitors-vote-actions/README.md)) had the right types for `0x5996930` and `0x59c6ff0` but 486 and 534 bytes. The two points above are the difference.

## What decides the form (inferred from the builds below)

- `RawVec::grow_one` must be compiled in the same codegen unit as the reader. Only then does LLVM know that it does not keep the address of the vector, so the pointer can stay in a register. It is still called through a slot when the crate is a library, because it is a shared generic there.
- `from_unique_rows` must be in another unit. Otherwise LLVM sees that it does not write to its argument and drops the copy: `0x5996930` then has 480 bytes instead of 517.

This says how the node's code was divided at these places. It does not give the node's unit count or crate names.

## Harness and build devices

`harness/rdr` reads the three maps. The record types come from RE-005-i3912-l1map-rmp-visitors-2 (`harness/l`), the map from crate `m2` of RE-001-node115-foundation-l1-map-serde-visitors; both are used unchanged. `harness/src/main.rs` only calls the library.
Devices, not claims about the node: 4 codegen units for `rdr` (the setting is unset for every other crate) and one more `from_unique_rows` call with rows of another type. Together they put the reader and `grow_one` in one unit and `from_unique_rows` in another.
[forms.log](forms.log) has other source and unit choices from the search. Some other divisions also give several of the functions. In every build listed there without a match, the size differs too.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: constants by content, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Referenced functions and how far their identity is shown (`referents` in `records.json`):

| Function | Node address | Basis |
| --- | --- | --- |
| raw_vec::handle_error | `0x141e264` | equal body |
| rmp_serde any_num | `0x14b7aa0` | equal body |
| panic_const_add_overflow | `0x1681da0` | equal body |
| RawVec::grow_one | `0x43bbc60` | different body: 94 bytes built, 100 in the node |
| rmp_serde deserialize_enum | `0x478deb0` | equal body |
| rmp_serde Error::custom | `0x4891b10` | equal body |
| rmp_serde any_inner (element, key or value) | `0x4941f00` | different body: 6145 bytes built, 6553 in the node |
| rmp_serde any_inner (element, key or value) | `0x494df40` | equal body |
| rmp_serde any_inner (element, key or value) | `0x4b837a0` | equal body |
| rmp_serde any_inner (element, key or value) | `0x4baf7d0` | equal body |
| rmp_serde any_inner (element, key or value) | `0x4bc07c0` | equal body |
| L1Map::from_unique_rows | `0x4daca80` | different body: 2786 bytes built, 448 in the node |
| L1Map::from_unique_rows | `0x4dacc40` | different body: 2384 bytes built, 408 in the node |
| L1Map::from_unique_rows | `0x4db2f80` | different body: 2874 bytes built, 472 in the node |
| element visitor visit_u8 | `0x5891e90` | equal body |
| element visitor visit_u8 | `0x5897510` | equal body |
| element visitor visit_u8 | `0x589dd90` | equal body |
| drop glue of the row vector | `0x5949200` | equal body |
| drop glue of the row vector | `0x594c890` | equal body |
| RawVec::grow_one | `0x5962620` | equal body |
| RawVec::grow_one | `0x5962770` | equal body |
| _rjem_malloc | `0x6355830` | not compiled by this harness |
| _rjem_sdallocx | `0x635de30` | not compiled by this harness |
| _Unwind_Resume | `0x63f0a50` | static or table |

"equal body" means that the harness compiles the callee too and it equals the node function outside its own fields. The others are tied to the node only by their place in the caller.

## Limits and unknowns

- One compiled body can fit several element types of the same layout. `NodeIp`, `FirewallEntry`, `Spot` and `Range` are model names.
- The bindings in `cases.json` were read from the node fields. The check on them is that one symbol has one address over all seven functions, plus the basis in the table.
- The callers and the bodies of callees listed as different are not claimed.
- `verify.py` is an unchanged copy of the one in [hinted-optional-rows](../RE-001-node115-l1map-hinted-optional-rows/README.md).

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0 (all dependencies are in the repository):

```sh
python3 -B research/work-items/RE-001-node115-l1map-ip-map-readers/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the command above.
