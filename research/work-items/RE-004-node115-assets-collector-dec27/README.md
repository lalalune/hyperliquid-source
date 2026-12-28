# RE-004 #3908 · Link the all-assets collector at 0x23446c0

One existing Assets window on Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and reference revision `3a2ab957b183a2955a8848616ff36a956d078d9c`.
The complete FDE covers ELF VAs `[0x23446c0,0x2344d70)`, file offsets
`[0x23436c0,0x2343d70)`. All addresses below are ELF VAs unless marked as offsets.

| Comparison against the same 1,712 bytes | Equal | Different |
|---|---:|---:|
| Original unlinked Rust object | 1,656 | 56 |
| First prediction using the peers' Location address | 1,700 | 12 |
| Prediction distinguishing duplicate Locations | 1,712 | 0 |

The final SHA-256 is `045c9c8545c5b1c098d97294a085c8251d89253a8713f9014a0de7b9f2b53325`.
All 14 four-byte operands decode to their predictions. No comparison masks, padding or truncation.

## Inputs and method

The [registry shard](../../byte-windows/api7-collectors-match-1226.json) selected
`node115-i3908-universe-assets-23446c0`. Its [original packet](../RE-004-node115-universe-assets/)
already matched the non-relocation bytes and recorded observed operands. It left their prediction
open. The [inventory](../RE-004-node115-assets-identity-inventory/inventory.tsv) lists four
callers. [Snapshot consumers](../RE-009-node115-snapshot-item-consumers/) covers a caller.

The only instruction source for [placed.bin](placed.bin) is the unchanged 1,712-byte
`bodies.bin` in that original packet, SHA-256
`1adf0eb855af9af5b667bb40d710be4ee849b9542520c427e41b4df643aacd50`.
It retains a post-ThinLTO Rust `Vec::from_iter` section. The upstream harness used rustc 1.95.0,
edition 2024, x86_64-unknown-linux-gnu, opt-level 3, overflow checks and one codegen unit.
This replay checks its four Rust input hashes and reuses the retained build without compiling.

[verify.py](verify.py) pins ten evidence files and checks the node digest. The collector supplies
only object metadata and unlinked bytes. Its census fields `target_destination` and `check` never
enter the calculation. The ELF reader refuses access to the collector during prediction.
For each disjoint peer, the verifier checks FDE size, full body hashes and the instruction
carrying the RELA field. It decodes the peer displacement from #115. For the collector it
writes signed little-endian `destination - 4 - (0x23446c0 + offset)` into each zero field.
The comparator reads the held-out body only after the prediction is complete.
[records.json](records.json) maps each field's `derivation` to its entry in `bindings`,
retains all three difference lists and records the per-field controls.

## Destinations

The [PDI collectors](../RE-004-node115-pdi-collectors/) at `0x22b3160`, `0x234b760` and
`0x236a120`, [oracle rows](../RE-004-node115-oracle-price-rows/) at `0x2357a10` and
[token totals](../RE-004-node115-token-total-rows/) at `0x234b000` supply disjoint references.
GOTPCREL (9) names the slot. Its R_X86_64_RELATIVE addend identifies the entry.
PLT32 (4) uses a direct call. PC32 (2) addresses a Rust Location.

| Field offsets in hex | Kind | Prediction | Corroboration |
|---|---:|---|---|
| 2ae, 684 | 9 | `0x64df498` | RawVec handle_error → `0x141e264` |
| 2bf | 9 | `0x64df480` | _rjem_malloc → `0x6355830` |
| 5e1 | 4 | `0x231e050` | RawVecInner reserve, two peer calls |
| 645, 654, 663, 670 | 2 | `0x642d970` | PDI Location selected below |
| 64b, 669 | 9 | `0x64df870` | Multiply overflow → `0x1681dc0` |
| 65a, 676 | 9 | `0x64df520` | Add overflow → `0x1681da0` |
| 6a4 | 9 | `0x64df4a0` | _rjem_sdallocx → `0x635de30` |
| 6ac | 4 | `0x63f0a50` | PLT stub with _Unwind_Resume JUMP_SLOT |

Exact shared symbol names agree across peers. Each GOT entry has a single RELATIVE slot.
The panic functions reference distinct multiply and add messages. The
[alloc comparison](../RE-002-node115-sort-reverse-link/) corroborates allocator bindings
and supplies 34 linked 142-byte reserve bodies, each rechecked here. Oracle field `+0x1f1`
has the same mangled reserve name after removing the `unlikely.` section prefix and LLVM
suffix. Token field `+0x3b4` passes alignment 8 and size 16 like this collector. Both select
the same copy. The verifier resolves the PLT import through `.rela.plt` and `.dynsym`.

### Why the first Location prediction failed

Five checked products in the unlinked collector multiply the word at +0x50 by 10,000
and add an index. Following overflow and carry branches reaches four LEAs for one object
symbol. The same arithmetic in the PDI and oracle peers gives ten references to
`0x64443f0`, identifying `l1/src/asset/pdi.rs` line 32 column 14. Directly reusing that
address failed at three bytes per LEA. The verifier reproduces this negative.

Ten RELATIVE-backed records in `.data.rel.ro` encode that same path, length, line and
column. Scanning only the two disjoint parts of `.text` finds 104 adjacent
`lea rdi,[rip+disp32]` and indirect panic calls to the identified slots. Instruction
boundaries are checked from their FDE starts. Nine copies have such uses.
Only `0x642d970` is left. A separate check requires it to be uniquely closest among
the ten to both Location records at `0x642cd18` and `0x642cd30`. All four direct callers
reference these two `info_server/src/save_l4_snapshots.rs` sites on line 51.
This selection is an inference for this link. Other instruction forms can reference a
Location, and linker proximity alone cannot prove ownership. Full byte comparison
and decoding of all four held-out operands test the inference.

## Offline replay

From the repository root with Python 3.12.14, Capstone 5.0.7 (x86-64 Intel syntax)
and pyelftools 0.33, run the following. For an isolated packet set `R` to the
absolute checkout root and `p` to the packet directory. The default root is
`Path(__file__).resolve().parents[3]`.

```sh
R="$(pwd)"
p=research/work-items/RE-004-node115-assets-collector-dec27
python3 -B "$p/verify.py" --root "$R" --predict
python3 -B "$p/verify.py" --root "$R"
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

Use `--write` in place of `--predict` to regenerate only the JSON and binary after checks.
The default check reproduces both in memory. [offline.log](offline.log) records a real replay.
Eight conflicting peer choices fail before comparison. Substituting other GOT slots or
their referents, the other nine Locations per LEA, 33 other reserve copies and 277 other
PLT stubs rejects 386 wrong choices. Omitting each addend and flipping every bit individually
also fail.

Static scope only. No captured or reconstructed program ran. No additional window or gate
is claimed. Original source types, the actual unit layout, full helper behavior, unwind
placement and ownership remain open. A next check is to establish the collector's ownership
from the four snapshot call paths independently of the duplicate Location.
