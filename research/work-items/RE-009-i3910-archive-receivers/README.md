# RE-009 #3910 · Archive header Bytes receivers

**One replacement drop is excluded on ordinary paths. Two reader cleanup
sites and one admission failure site have three possible method tables
when the value comes from the checked MessagePack reader.** The admission
function also receives other inputs. A JSON array visitor can construct a
fourth table. These are conditional bounds and leave the existing
[dynamic records](../RE-009-i3910-indirect-fp/records.json) intact.

The sole target is the Linux x86-64 node #115 ELF at
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses use its link-time virtual addresses except the identified
native build columns. Static analysis only. Neither executable ran.

## Which calls can use the header

| Site | Frame table word | Finding |
| --- | --- | --- |
| `0x1968f20+0xe63` | `rsp+0xdc0` | Replacement requires contradictory tests of the old map tag. |
| `0x1968f20+0x2673` | `rsp+0x18e0` | Sequence cleanup after an admitted block. A one-field sequence reaches the short-input diagnostic after admission. |
| `0x1968f20+0x286c` | `rsp+0xdc0` | Map cleanup requires a present block and a set ownership bit. A truncated later key can enter the cleanup with the bit set. |
| `0x41d5d90+0x22a` | `rsp+0x110` | Admission rejection after conversion. The first mismatch branch is the header hash comparison at `+0x81`. Further branches check the block roots. |

[sites.tsv](sites.tsv) gives the absolute PCs. Each instruction calls
`[rax+0x20]`. The four words starting at the given frame offset are the
table, byte pointer, length and owner. The code passes the address of the
owner word in `rdi`, the byte pointer in `rsi` and the length in `rdx`.
The register and stack checks reproduce all four prior site records.

In the reader, `+0x804` compares the old tag at `rsp+0xd80` to two.
Only equality continues to `+0x812`. On the path to the replacement test,
the enum result occupies `[0x610,0x978)` and admission uses
`[0x230,0x5b0)`. The two copy destinations are `[0x9a0,0xd18)`
and `[0x18a0,0x1bf0)`. These intervals miss the tag. Error producers at
`+0x867` and `+0xd0a` supply two and leave through `+0xe18`.
At `+0xe39` the same old tag is still two, so `+0xe41` skips the
replacement drop. Installation writes the new tag at `+0xe73` and its
suffix at `+0xefe`. The later load at `+0x2836` sees either the initial
two or an installed tag. `setne al` and `test al,r14b` additionally
require the ownership bit. Its reaching writes are zero at `+0x21a7`
or one at `+0x2246` and `+0x2751`.

## How a receiver reaches those offsets

The entry at `0x26985d0+0x48` supplies a reference reader with a fresh
marker cache and depth 32. The successful chain is
`0x1968f20 → 0x17b82e0 → 0x18eabc0 → 0x1bf2a40 → 0x1a9ef20 → 0x18be2a0`.
[transfers.py](transfers.py) checks the sequence and map paths at each
layer. [records.json](records.json) includes the instructions, reaching
definitions, explicit stack writers, fixed copy sources and destinations,
branch cut sets and the ordinary instructions considered per FDE.

* The Header map arm calls at `+0x1138`. The two halves of its successful
  32-byte result move through frame offsets `0x2e0/0x50` to `0xd60/0xd70`.
  The null absence test at `+0x2794` gates their transfer to `0xd0/0xe0`
  and finally `0x920/0x930`. The sequence arm calls at `+0x2e5e` and
  packs the same halves through `0x400/0x410` and `0x8c0/0x8d0`.
  Seven reaching definitions of `r8d` at `+0x42a` supply the failure
  value two. The remaining definition follows the successful pack.
  Both arms place the first word `0x40` bytes into the `0x300`-byte header.
* The sealed and block readers split after `0x28` bytes. Each full
  header offset `0x40` becomes `0x18` in the copied suffix. Reassembly
  restores `0x40` in the `0x320`- and `0x368`-byte results. The enum
  wrapper's second candidate success producer at `0x18bf580` always
  writes two. The scalar-as-header helper `0x183c860` fails the first
  fixed hash via `0x264e150` or exits on missing input or overflow.
* On normal return, `0x176cc20` copies the first `0x300` bytes from the
  incoming wire value through `rsp+0x70` to the caller's `rsp+0xd0`.
  Its later tag at `+0x300` is two. The two alternate recomputation
  branches test that same constant. The header word lands at
  `0xd0+0x40 = 0x110`. The hash path `0x1426dc0 → 0x1427910` and
  length helper `0x14268e0` read the adjacent pointer and length at
  `+0x48/+0x50`. On acceptance the `0x378`-byte checked value moves to
  output `+8`. On rejection the routine releases the original receiver.
* The reader sequence transfers the checked value to `0x610` then its
  suffix to `0x18c8`. The map uses `0x9a0` then `0x18a0` then `0xda8`.
  Adding `0x18` yields the two cleanup frame offsets.

## Which tables the producers select

| Table | Drop at slot four | Condition |
| --- | --- | --- |
| `0x6403fc0` | `0x161bce0` | Empty exact allocation, pointer 1, zero owner |
| `0x64040e8` | `0x161c4c0` | Positive exact allocation, even pointer, owner with low bit set |
| `0x64040c0` | `0x161c3f0` | Positive exact allocation, odd pointer, owner equal to the pointer |
| `0x6404008` | `0x161bc50` | Spare capacity and a separate shared owner |

[visitors.py](visitors.py) verifies the actual tag writers and alternative
diagnostics. Raw binary and the invalid UTF-8 fallback call `0x26912b0`.
Zero selects the static table. A positive length allocates and copies that
many bytes, then tests the returned pointer's low bit. The odd branch is
retained as a conservative possibility. No allocator alignment guarantee
or observed odd allocation is claimed.

The array visitor at `0x2691610` reads the full unsigned 32-bit count `n`.
Zero has its own empty arm. Otherwise the capacity is `n`, the initial
length is zero and `ebp = n-1`. Before each successful element read,
`n = length + ebp + 1`. The comparison at `+0x10c` therefore skips
reserve. Appending increases length by one. Adding `0xffffffff` to
`ebp` sets carry exactly when its old value was positive. Another
iteration preserves the invariant, while the no-carry exit has
`length = n = capacity`. The arithmetic check bounds affine expressions
at all vertices of the initial, continuing and terminal integer domains.
The spare table load at `+0x21b` cannot supply such a result.

Valid text goes to `0x2691ed0`. The actual `0x167afd0` success stores
write `rsi` to both capacity and length. Its two other normal exits
write the minimum signed 64-bit sentinel and take the caller's overflow
branch. Thus the shared arm at `+0x95` cannot supply a successful
decoded string. The map, extension and numeric diagnostic paths are
checked separately.

## Why the constructor stays open

[callers.tsv](callers.tsv) lists 11 RIP-relative calls via
`0x64e25a8`. Two belong to the reader and two other callers use the
same enum decoder. Four use two further MessagePack decoder families.
[contexts.py](contexts.py) checks their call paths and observed
visitor tables. Eight functions of one family agree in normalized shape.
Cross-family shape agreement alone gives no exhaustive path bound.
One scalar producer at `0x43f9100` always returns tag two, excluding
`0x3b6b4e0+0x96`. The remaining two callers use JSON.

The first JSON chain is
`0x22eb590 → 0x1e8b2f0 → 0x1e9d640 → 0x1e7a3e0 → 0x1df0d80 → 0x26918d0`.
The nine-byte key `extraData` selects index 12 at `0x22e19d0+0xf1`.
The header's cell 12 lands at `+0x486` and the JSON array case selects
the visitor at `+0x143`. Given one accepted byte then the closing
bracket, the first append starts at zero capacity and calls `0x141e080`.
Successful growth stores eight. Length one differs from eight, so
`+0xf2` selects the shared allocation at `+0x118` and table
`0x6404008` at `+0x143`. The checked copy chain can carry that receiver
to admission if the other fields succeed. A failed hash then enters
`+0x22a`. The second JSON dispatcher at `0x3f82fb0` has a similar
reserve and spare-capacity branch. This is a conditional static
counterexample to applying the exact-capacity invariant to JSON.
No end-to-end accepted block, runtime execution or complete JSON
constructor census is asserted.

## Compiler comparison and limits

The existing [decode-full build](../RE-009-i3910-decode-full/) on Boat
09 supplied native ELF SHA-256
`68dd5dccfda1c414418b07a7cb89dbcd44bd552c58e8df8ddd6dbbb81c4e86af`.
[linked.py](linked.py) starts from that reader's actual linked PC,
walks both calls at each nested branch and follows the visitor loads
and loader relocations to four tables. [slots.tsv](slots.tsv) contains
20 checked RELATIVE pointers to 19 distinct method FDEs, with the
shared uniqueness implementation of the two promotable tables counted
once. The target addends also agree with the prior independent
[bytes-block link](../RE-002-node115-bytes-block-link/linked-comparison.json).
The [integration slot list](../RE-009-i3910-storage-integration/slots.tsv)
includes the different `0x648c7d0` contract fallback. All four new
40-byte extents consist entirely of RELATIVE words. Each fails the
existing byte registry's non-relocation-byte requirement. The evidence
adds zero registered bytes and changes no ownership or acceptance gate.

[link.json](link.json) pairs 29 FDEs covering 52,139 bytes after masking
838 four-byte RIP displacements and external branch operands. This leaves
48,787 compared bytes. The masks must be identical on both sides.
All 172 parent fields agree with the earlier object metadata. Only the
listed call paths and table bindings receive operand-level checks here.
Two next calls differ in size, conversion at `0x176cc20` (605 versus
776 bytes) and hex decoding at `0x167afd0` (657 versus 337 bytes).
Their path arguments above rely on the authenticated target instructions.
No transitive body, LSDA, whole-ELF or full Storage equivalence follows.

The graph checks use normal instruction successors, FDE bounds, signed
switch entries and the inherited no-return list. They omit exception
edges identified from LSDA sites. The 108 checked FDEs contain 23,948
entry-reachable instructions under this model. Stack checks follow
explicit writes, direct frame aliases and known bulk copies. They assume
correct SysV call boundaries, successful ordinary allocation, valid
decoder/ownership state, non-overlapping live buffers, and no unmodeled
writes through other aliases or nominally borrowed inputs. No proof is
claimed for arbitrary incoming pointers, malformed in-memory objects,
exception unwinding or concurrent mutation. The census scans near
calls/jumps, RIP LEA, RELATIVE slots and RIP memory forms with a
terminal displacement in FDE-covered text. Computed calls elsewhere
and unindexed text remain outside the bound.

## Replay

From the repository root with Python 3.12 and Capstone 5.0.7 available,
run the following static checks.

```sh
p=research/work-items/RE-009-i3910-archive-receivers
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"
python3 -B -O "$p/verify.py"
```

[INPUTS.sha256](INPUTS.sha256) pins the consumed files. The verifier also
checks the previous build's entire source pin list. [compiled.bin](compiled.bin)
and [capture.json](capture.json) preserve only the selected native slices,
symbols and loader slots. To repeat extraction, rebuild the earlier
offline probe with its [build command](../RE-009-i3910-decode-full/build.sh)
and pass its `target/x86_64-unknown-linux-gnu/release/decode-reference`
path to `verify.py --elf`. [offline.log](offline.log) records full native
re-extraction and an optimized-Python replay. Both exercise 12 negative
controls including altered function bytes, a swapped method, wrong branch,
incorrect frame offsets, an omitted output path, an invalid array step,
an overwritten receiver, and the four ineligible table registrations.
