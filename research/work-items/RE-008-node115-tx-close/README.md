# RE-008 / #3926 · Why are three server sender drops seven bytes short?

Consensus channel helpers in Linux x86-64 node #115, ELF VAs in
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference b3639b395eeb181331be098b23b603548bc77782. This follows the
[batch 17 mismatch](../RE-008-node115-consensus-identity-batch-17/README.md)
and the two [server callers](../RE-008-node115-server-links/README.md).

## Reproduce

Linux x86-64, rustc and Cargo 1.95.0 (LLVM 22.1.2), Python 3.12,
Capstone 5.0.7, pyelftools 0.33, from the repository root.

```sh
d=research/work-items/RE-008-node115-tx-close
(cd "$d" && sha256sum -c MANIFEST.sha256)
bash "$d/build.sh" >work/tx-close.log
cmp "$d/offline.log" work/tx-close.log
```

[Build commands](build.sh) compile the MIT [batch 17 model](../RE-008-node115-consensus-identity-batch-17/source/)
against Tokio 1.53.1 from the [locked Links harness](../RE-008-node115-consensus-links-drop-bytes/Cargo.lock).
Two separate ThinLTO builds share the dependency cache. Intermediate
objects stay under work/. The cdylib link allows unresolved allocator
symbols so rustc will emit post-LTO objects. No library or node is run.
[Raw output](offline.log) records both full-body hashes, each chosen
symbol and all nine caller edges. Absolute build paths can affect the
anonymous symbol and Location path length in the log.

## Evidence

| Complete FDE, end exclusive | Element bytes | Header offset | Allocation |
|---|---:|---:|---:|
| 0x2cdaf10..0x2cdb155 | 40 | 0x500 | 0x520 |
| 0x2cdb3b0..0x2cdb5f5 | 8 | 0x100 | 0x120 |
| 0x2cdb850..0x2cdba95 | 32 | 0x400 | 0x420 |

All three have a sender-count decrement at channel +0x1c8. Only the last
sender advances the tail position at +0x88, finds the block, sets bit
33 at header +16 and attempts to wake the receiver. The wake tail jump
through [rax+8] is dynamic. The overflow path checks the block start
against UINT64_MAX minus 32 before allocating. The target Location
points to Tokio sync/mpsc/block.rs line 361 column 36, the checked
addition in Block::grow. The object path has a different prefix.

[Comparator](compare.py) checks the complete STT_FUNC and FDE ranges.
The target computes rax = rcx + header at +0x98, +0xb4 and +0x1d3.
These definitions cover the initial entry, retry and successful tail
advance paths. At +0xc8 it saves rcx in rbx before loading the next
pointer. With no successor, +0xdb loads r13 through rax. The object
instead uses [rbx + header] at +0xd0. This accounts for three extra
seven-byte LEAs and a four-byte shorter load. Two alignment NOPs
shrink by seven bytes each. The net change is **+7 bytes**.

For each pair, 124 object and 127 target instructions decode. After
setting aside four NOPs on each side and checking the three target
LEAs separately, 120 corresponding instructions remain. The comparator
checks the 17 direct branches by opcode name and destination within
the paired instruction lists, the one changed load by operands and
the four RIP fields below by relocation and endpoint. Other instruction
bytes must agree. This diagnostic comparison gives no aligned byte credit.

| Object → target field | Object RELA, addend −4 | Target slot → RELATIVE addend | Inference |
|---|---|---|---|
| +0x9b → +0xa2 | GOTPCREL | 0x64df480 → 0x6355830 | _rjem_malloc |
| +0x22d → +0x234 | GOTPCREL | 0x64df490 → 0x141e251 | handle_alloc_error |
| +0x234 → +0x23b | PC32 | 0x644ee98 → 0x43165f | overflow Location and path |
| +0x23a → +0x241 | GOTPCREL | 0x64df520 → 0x1681da0 | panic_const_add_overflow |

The FDE tails differ only in one DW_CFA_advance_loc2 operand
(0x18a → 0x191). No target LSDA. Each case rejects another compiled
element width, one-byte extension and truncation, and one-bit changes
to the header offset, three LEAs and four target RIP fields.

## Limits

Three full extent mismatches (574 versus 581), zero raw or
relocation-qualified windows. No registry or gate changes. The model
establishes strides, without unique payload types. The original build
partition, CIE, allocator and panic implementations, concrete wake
vtable and final placement remain open. [prelink.py](prelink.py) uses the pinned Linux rustc distribution’s
libLLVM.so.22 C API to check both saved ThinLTO inputs. The Tx drops
and Block::grow bodies already occupy distinct codegen units. All 11
definitions of each family have matching declarations in the other
unit. This split alone leaves the seven-byte gap. Would placing
find_block in a third unit preserve the three header addresses?
