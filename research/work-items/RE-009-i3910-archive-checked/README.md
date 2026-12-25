# RE-009 #3910 · Shared EVM block admission in the archive decoder

**Result.** The 153 instructions in the Linux x86-64 #115 FDE
[`0x41d5d90`, `0x41d60cc`) match all 828 bytes after placement. The
compiler emits 764 matching bytes outside 16 relocation fields. The
initial 13-field placement and the 819/828 comparison are preserved.
The final three fields follow from a separate blinded reference census
under the retained-use assumption below. No component gate is requested.

Target `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference revision `f00aaa6bfb03b4c52d03ea4b3193ee0ce6fe956c`.
On Boat, the read-only source snapshot was `7f21f18d2f99514a8d8d5c84635931ecb883bada`.
The two archive-block manifest files and the new Alloy block-roots witness
shard were overlaid from the reference revision in private scratch space.
The only archive-block changes between those inputs pin bytes 1.11.1.

## Who owns this code?

`0x1968f20` is the registered Storage `EvmArchiveBlock` decoder. Its
sequence and map paths call the shared conversion through the same
`R_X86_64_RELATIVE` slot `0x64e25a8` at `0x19693ee` and `0x1969b95`.
Both branch on tag 1 in the result. The first copies `0x378` bytes
from result+8 on success. At `0x1969ba9` the second starts loading the
error payload at offsets relative to result+16.

The current registry attributes the single shared routine to **storage**.
There is also substantial evidence of EVM use. Four first-party EVM
readers (`0x22eb590`, `0x22eb9a0`, `0x4212c50`, `0x5af82c0`) call it, its
first callee is the EVM wire conversion `0x176cc20`, and its input and
output are individual blocks. It does not consume an archive key, receipts,
system transactions or precompile maps. Four additional sites belong to
registered dependency readers. The site at `0x421300e` in `0x4212d60`
has no component attribution here. `verify.py` scans the whole .text for
E8/E9 to this entry and FF 15/25 to its slot, then checks each hit against
instructions decoded from its enclosing FDE. The 11 hits are FF 15 calls.
Other indirect paths are outside this search.

## Observations and reconstruction

[Earlier admission work](../RE-009-node115-archive-admission/README.md)
and [the Rust archive type](../../../src/node115-db/archive-block/checked.rs)
establish the semantics of this shared path. [model.rs](model.rs) keeps
the supplied hash in an initialized OnceCell and reuses the actual wire
type, signed-envelope conversion and Alloy routines. The result layout
uses an inferred aligned 112-byte error type. Only discriminant 357 is
observed in the function. The competing variant models layout alone.

* `0x41d5da5` assembles the block. `0x41d5de7` recomputes its header hash.
  The lazy hash fallback at `0x41d6081` uses the header and its cache.
* The three root calls precede the checks. The body must have zero ommers.
  Header offsets +0x80 and +0xc0 hold the ommers and transaction roots.
  A zero block number at +0x220 requires the empty trie root at +0xa0 and
  a present empty trie root at +0x27c. For every nonzero number, state
  must be zero and withdrawal presence and bytes must match the body.
  `0x41d6009` checks absence before comparing bytes at +0x27d.
* On rejection, `0x41d5f85` stores 357 at result+16 and 1 at result+0.
  The separate Display table at `0x7d8c1c` indexes to `0x46f12b7` and
  selects 23 bytes at `0x7ddeb9`, “EVM block hash mismatch”.
  Success copies 888 bytes to result+8 and stores zero at result+0.

## Rebuild and check

Run from the repository root with Linux x86-64 Rust 1.95.0, Python 3.12,
Capstone 5 and pyelftools 0.33. The build uses the existing locked offline
archive-block crate and a temporary target directory. There is no node
execution. Only the newly compiled Rust test harness runs.

```sh
p=research/work-items/RE-009-i3910-archive-checked
bash "$p/rebuild.sh"
python3 -OB "$p/verify.py"
python3 -OB "$p/link_drops.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[offline.log](offline.log) records the build and tests. The 23 checked-block
cases come from the digest-checked [interpreter vectors](../RE-009-i3910-block-reader-emulation-115/vectors.jsonl).
All 11 accepts and 12 rejections agree with both the recorded expectations
and production `CheckedBlock`. They exercise all five transaction envelope
kinds, genesis overrides, independent root mismatches, missing and present
withdrawals, and a changed receipts root. Another 18 synthetic cases
use numbers 2^32, 2^63 and u64::MAX, wrong state, and one-bit corruptions
on both sides of each hash half. Layout checks include both result arms.

[object.json](object.json) preserves unlinked bytes, emitted symbols, RELA
fields, unwind data, helper comparison inputs, and two source-control
builds. Compiler crate hash suffixes and anonymous label hashes can vary
by path. They are normalized only when comparing symbol names across
rebuilds. [records.json](records.json) keeps raw and placed comparisons.
[disassembly.log](disassembly.log) covers the entire admission FDE and all
caller sites.

## Operand evidence

The placement function accepts compiled source bytes, symbol-based bindings
and a link address. It has no access to the target body. Each four-byte
ELF field uses S+A-P with the chosen GOT slot, PLT stub or direct address.
The comparison then checks every actual target operand. There is no
instruction rewriting, relaxation, branch normalization or padding mask.

| Source offsets | Binding and disjoint evidence |
| --- | --- |
| `0x17`, `0x59` | Unique relative GOT slots `0x64e22d8` and `0x64df880` to the registered wire conversion `0x176cc20` and Header hash `0x1426dc0`. |
| `0xa0`, `0xb8`, `0xe2` | Registered roots `0x432b940`, `0x43140f0`, `0x1439bc0` in the same order in three other functions. The transaction helper indexes at stride 0x150 then calls `0x3ef37d0`. The withdrawal helper indexes at 3 × 16 bytes. |
| `0x14a`, `0x156`, `0x24f` | The object’s 32-byte Alloy empty-trie constant occurs once in .rodata at `0x457c40`. Addends +12, −4, −4 select +16, +0, +0 under RIP-relative addressing. |
| `0x2e1`, `0x332` | Dynamic symbol memcpy GLOB_DAT `0x64df508` and the _Unwind_Resume PLT stub `0x63f0a50` from its JUMP_SLOT. |
| `0x302` | The same three disjoint root callers each call `0x43ccd70` twice. Its vtable `0x6487df8` names callbacks `0x4354360` and `0x43ccdc0`. Both call Header hash through `0x64df880`. |
| `0x31a`, `0x338` | Unique relative GOT slot `0x64df4c0` to registered core panic_in_cleanup `0x1680cab`. |
| `0x231`, `0x312`, `0x32a` | Conditional Storage pair `0x4231a30` (body) twice and `0x4232010` (block). Both edges of the latter call or tail-jump to the former. The first comparison masks all three. |

The three companion FDEs are `0x29a6b90`, `0x5601e50`, `0x5605ee0`.
Seven initializer bodies match the object outside relocations. Three of
those have two Header-hash callbacks. The common caller pattern selects
the registered specialization above. Twenty 80-byte block-drop bodies fit
the emitted cleanup wrapper outside relocations. The particular Storage
pair is consistent with the body and the prior mapping, but the wrapper
shape alone cannot choose one copy. The dispatch at `0x41d5fba` through
`[rax+0x20]` matches the bytes 1.11.1 by-reference data drop ABI. Its
runtime vtable value is unspecified.

The 52-byte FDE at `0x12967d8` and 32-byte CIE at `0x103d604` agree
after accounting for frame pointers and the shared personality slot.
All 56 bytes of the LSDA at `0x331fe0` agree directly. The controls reject
764 separate one-bit non-relocation errors, all 16 wrong destinations,
a VA shift, both one-byte body shifts and truncation. Error 358 differs
at +0x1f9. An equivalent single Option comparison changes the tag test
and branch at +0x280 and +0x281. Neither difference is masked.

### Distinguishing the twenty drop wrappers

The independent compiler object has two relocation entries in the wrapper,
at +44 (tail jump) and +62 (call during unwinding). Both name precisely the
BlockBody function used twice in the admission caller. The observed Rust
relocations are recorded in [drop-bindings.json](drop-bindings.json).
[link_drops.py](link_drops.py) replaces **all** 828 bytes by 0xcc, then
independently by zero, before identifying the cleanup pair. It finds twenty
whole, 80-byte wrappers matching every non-relocation byte and enumerates
incoming E8, E9 and RIP-relative LEA references at instruction boundaries
in enclosing .text FDEs, plus R_X86_64_RELATIVE references.

Eighteen wrappers have a caller in the remaining text. Of the two without
one, 0x4534290 is addressed by the relative pointer at 0x648eb98.
Only 0x4232010 has no outside reference in that census. Its +43 and +61
instructions both reach the 429-byte FDE 0x4231a30. The prediction is
unchanged under both fills. Removing the distinguishing pointer leaves
two possibilities. Adding a user of the selected wrapper leaves none.
Revealing the caller then confirms all 828 bytes and rejects every other
wrapper assignment. [linked.hex](linked.hex) comes from the compiler
bytes and S+A-P only. [drop-replay.log](drop-replay.log) records the result.

This inference assumes each retained wrapper has at least one use visible
through the scanned encodings or the held-out function. A retained unused
section, an unindexed user or a different address-materialization sequence
could invalidate that premise. The original masked result in
[records.json](records.json) remains available without this premise.

Only the admission function is submitted. The Rust helper boundaries model
direct calls to existing routines. This result establishes neither identical
helper bodies, complete error variants, unwind execution, runtime archive
behavior nor a full module gate.

The local `storage-archive-checked.json` records the comparison at the time of the probe.
The shared registry already has these extents. The integration updates those
entries in place and retains the previous compiler comparison. The local
file is excluded from the registry to prevent duplicate credit.
