# RE-002-node115-i11390-pair-b — Which nested key widths fit two paired-map loaders?

Foundation / rust-alloc, #11390 under #3929. Linux x86-64 node #115 only,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Starting checkout `c6a201f3d929ab621c6d81e0a853e1f9382fce58`. The shared
checkout advanced during analysis. The [offline replay](validation.log) ran at
`34812095f7d78fef33dfc070c9f3d9d8f901b06a`. All paths here are packet-local.

**Observation.** Both complete loaders and their seven distinct direct Rust
helpers match a compiled 32/20-byte inner-key model outside object relocations.
Two different key layouts produce the very same loader bytes. Following the
two tree drains distinguishes the alternatives.

The registry already covers `0x144dd50` and `0x1cfc450`. The
[earlier loader packet](../RE-001-foundation-map-loaders/) listed these two
other peers and their slots, but only qualified the first two family members.
The verifier finds zero overlaps for the two intervals below across the inline
registry and all shards at the published base
`b885d84fed97f282dbb34a0af3e8f3044067e074`. This parent has the same
registry as the original local build. It checks the four
registered caller extents and hashes at that revision and in the working tree.
For these two intervals the live scan permits only an exact registration of
this packet's compiled bytes, target extent, dependency and relocation evidence.
The replay requires a local Git checkout containing that commit and blobs.
No lazy fetch runs. The separate 3,278-byte `0x1d07d00` lead remains open after exploratory
tagged-row builds produced different extents. No credit for that lead.

## Reproduce

From repository root on Linux x86-64 with the installed Rust 1.95.0 toolchain,
Python 3.14.10, Capstone 5.0.7 and util-linux taskset 2.42.4, run

```sh
p=research/work-items/RE-002-node115-i11390-pair-b
sha256sum artifacts/node/115/hl-node
python3 -B "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[verify.py](verify.py) builds the MIT [Rust probe](../RE-001-foundation-map-loaders/main.rs)
with its original L1Map and allocator inputs, applying the existing borrow
specialization to scratch copies only. [records.json](records.json) pins all
input hashes, object hashes and the exact rustc command. Rust sysroot commit
`59807616e1fa2540724bfbac14d7976d7e4a3860`, LLVM 22.1.2, edition 2021,
opt-level 3, overflow checks, ThinLTO, four codegen units, import limit 120.
Four serial invocations on one CPU under ignored `work/i11390-pair-b/`.
No Cargo graph, link, network or binary execution. Both positive builds agree
on all four probe objects and reproduce the prior object hashes.
Default replay checks the archived output. `--record` regenerates it.

## Evidence

All addresses are original ELF VAs, ends exclusive. Each interval is a decoded
`.eh_frame` extent with 648 instructions. A full `.text` E8 rel32 scan yielded
these sites, each checked at an instruction boundary in its enclosing FDE.

| Loader | FDE record | Caller start / call site | Dedup cleanup |
|---|---|---|---|
| `0x4cccd80..0x4ccdb53` | `0x12ef530` | `0x5168f60 / 0x516904f`, `0x516b470 / 0x516b549` | `0x4c329a0` |
| `0x4d12930..0x4d13703` | `0x12f1d30` | `0x516a0c0 / 0x516a199`, `0x516cfe0 / 0x516d0cf` | `0x4c31a90` |

The first loader advances 96 bytes and compares two 16-byte key halves at
`0x4ccd05f` and `0x4ccd068`. On duplicate disposal the queue sizes scale by
104 and 96. The alternate paths reach the same two tree drains in both copies.

| VA | Hex | Instruction |
|---|---|---|
| `0x4cccf22` | `498d4660` | `lea rax, [r14 + 0x60]` |
| `0x4ccd0ed` | `486bf668` | `imul rsi, rsi, 0x68` |
| `0x4ccd116` | `e8a52a5100` | `call 0x51dfbc0` |
| `0x4ccd1ab` | `48c1e005` | `shl rax, 5` |
| `0x4ccd1af` | `488d3440` | `lea rsi, [rax + rax*2]` |
| `0x4ccd1e6` | `e8a5085100` | `call 0x51dda90` |
| `0x51dfc00` | `0fb78f82040000` | `movzx ecx, word ptr [rdi + 0x482]` |
| `0x51ddad0` | `0fb78ffe030000` | `movzx ecx, word ptr [rdi + 0x3fe]` |

## Implementation and comparison

The whole post-ThinLTO `NodeRef::bulk_push` STT_FUNC in [bulk.hex](bulk.hex)
covers both FDEs. Each has **3,399/3,539 raw equal** and **3,395/3,395 equal
outside relocations**. Across 7,078 bytes that is 6,798 raw equal, 0 raw-equal
bodies, 2 relocation-qualified only, 0 unmatched. Per body the mask covers
36 four-byte RELA fields with addend −4 (7 PC32, 8 PLT32, 21 GOTPCREL).
Records retain every differing offset and destination. The verifier separately
checks the prior slot vectors, six relative GOT bindings, three assertion strings
and four node.rs Locations. All seven direct Rust helper bodies agree outside
their own fields, including both 91-byte cleanup functions. No helper credit.

**Inference and controls.** In this model a 32-byte outer key precedes two
32-byte maps. Each holds a queue or tree with a 72-byte opaque value. Tuple
padding hides inner key width changes in queue strides. Separate arrays of
eleven keys and values in tree nodes expose them. Each alternative compiles
to identical outer bytes with the same field positions and kinds. Both drains
still measure 938 bytes. The changed drain alone fails, as shown by the
candidate bytes and difference offsets in the records.

| Inner widths | First drain length offset / leaf / internal | Second drain length offset / leaf / internal | Differences outside candidate relocations |
|---|---|---|---|
| 32 / 20 | 0x482 / 0x488 / 0x4e8 | 0x3fe / 0x400 / 0x460 | 0 / 0 |
| 28 / 20 | 0x456 / 0x458 / 0x4b8 | unchanged | 228 / 0 |
| 32 / 24 | unchanged | 0x42a / 0x430 / 0x490 | 0 / 44 |

The 28-byte variant moves some relocation sites. Its mismatch count uses its
own fields. Each loader also rejects four boundary changes and an opcode flip.
All 36 operand flips and the sibling cleanup substitution at +0xdbf pass the
mask alone and fail the separate destination check.

## Results and limitations

Only the three tested layouts are distinguished. Original types and ownership,
indirect callers, dynamic import implementations, deeper helper edges, linked
unwind data, runtime behavior and whole-ELF identity remain open. No registry
edit or gate requested. Repository-wide checks belong to the coordinator.
Next, compare the slice cleanup called at `0x594d6e0` from `0x59d3350`
against this same two-map build.

## Recheck after independent registration

The independent BTree far-copy probe registered both previously uncovered
FDEs. Its binary source replaces the originally proposed hex file in the
live registry. The replay checks both 3,539-byte objects directly, including
the record index, both hashes and all 36 field positions, kinds, widths and
addends per function. The historical zero-overlap check remains in force.

[Offline replay](registered.log) at `78c6921a92e7a019048e91da591d918cfe9e1784`.
The original raw results and negative controls are retained. No new bytes
or acceptance credit.
