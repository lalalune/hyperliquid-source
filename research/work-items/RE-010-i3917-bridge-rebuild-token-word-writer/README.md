# RE-010 #3917: complete raw token-word writer dispatch

Component: bridge. Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `120f09890`, branch `codex/verified-round8-32`.
Pre-commit fetch: `862c4a7a0`; the only intervening ABI/word-crate changes
are integration of the earlier recursive sizing module, not this writer.
New independently authored MIT Rust: `src/node115-bridge-word-flatten/src/token_word_writer.rs`.
Claim: safe semantic recovery of the complete raw-token writer dispatch, with
an explicit dynamic-encoder call boundary. No native ABI/code identity claim.
Only static target reads and authored Rust executables are used; no node execution,
signing, hashing of requests, public services, shared edits or gate changes.

## Selection and scope

Reviewed latest main, bridge component paths, empty seed-candidate catalogue,
byte-window shards and all-branch history. Preserved earlier worker commits
`4cb7d906c`, `136841a3c`, `cee308377` and `9055971ce` cover collection, dynamic
byte tails, recursive sizes and normalization. Their files are untouched.
The highest-address remaining substantive raw writer callee in the established
encoding chain is `0x169df80`: sizing helpers are already recovered, and
`0x169e5a0`, `0x169e1d0` and growth `0x169c890` have registered dependency
comparisons. No registered full-body comparison was found for `0x169df80`.
Earlier request-token/preimage packets establish selected arms only.
This increment supplies every raw-writer arm, including arbitrary fixed-byte
chunking, full four-limb integers and the rejected compound-token branch.

The existing crate root is pinned by prior evidence. The new module is compiled
by the packet harness without editing that root or pending-round files. Export
and integration into the enclosing normalized encoder remain pending. This is
actual compiled Rust logic, but not a newly integrated public crate API.

## Original observations

All addresses are ELF VAs; this text region's file offset is VA minus `0x1000`.
The complete FDE is `0x169df80..0x169e1c4`, **580 bytes**, file offset `0x169cf80`.
`records.json` contains exact FDE records for this body, two callers, dynamic
callee and growth helper, their full hashes, all decoded branch/call edges,
RIP-relative operands and ELF dynamic relocation bindings. `observations.asm`
contains all original instruction bytes, without trailing spaces or padding.
The 7-entry relative table at `0x47b754` is authenticated separately.
The calls at `0x169e2b3` and `0x169e60e` bind the tail appender and head writer
respectively to this helper. These are focused callers, not a global xref census.

| Raw tag | Target destination | Established action |
| --- | --- | --- |
| 0 | `0x169e02c` | Append twelve zero bytes followed by the 20 address bytes |
| 1 | `0x169e082` | Append fixed bytes in 32-byte chunks, zero-padding the final chunk; empty emits nothing |
| 2, 6 | `0x169dfb3` | Forward pointer/count to `0x169de60` via direct tail jump |
| 3, 4 | `0x169dfd4` | Reverse four qword limbs and byte-swap each, yielding one big-endian word |
| 5 | `0x169e139` | Append 31 zero bytes and the input bool byte |
| 7, 8, 9 | `0x169e195` | Enter formatted panic branch; no destination writes precede it |

The fixed-byte loop computes `(length+31)>>5`, uses 32 for a zero remainder,
and selects the remainder only for the last iteration. It checks the selected
slice end before copying. Growth is tested against native vector capacity at
four sites; slot `0x64e2160` relocates to `0x169c890`. `memcpy` is an imported
symbol via `0x64df508`. Panic/bounds slots, Location references and formatter
`0x169d4d0` are preserved as observed edges, not claimed as recovered helpers.
No literal inventory or inferred source code was copied into the implementation.

## Implementation and tests

`append_token_words` preserves existing output, appends owned 32-byte words,
and accepts an explicit dynamic-tail function for tags 2/6. The replay uses a
spy with a recognizable header and padding to prove the exact payload is
forwarded, including empty slices. It does **not** substitute that spy for a
native dynamic encoder. That callee has a separate preserved recovery.
Compound tokens return `UnsupportedCompound` instead of unwinding; no native
panic ABI equivalence is claimed. Safe bools and valid Rust slices exclude
invalid bool representations, forged lengths and pointers. On valid slices,
the native unchecked length rounding cannot overflow the addressable length.
Allocator failure, invalid descriptors and panic payloads are outside this API.

The instruction-derived oracle follows the authenticated dispatch table and
uses a count/remainder loop independent of Rust's `chunks`. **1,775 cases**
cover lengths 0..129, 255/256/257, 511/512/513 and 1024, multiple destination
capacities, nonempty destination prefixes, each address byte, all 256 integer
bits, all-one integers, bools and compound rejection. Five compiled source
mutants are rejected: address offset (20 cases), limb order (512), final chunk
padding (387), empty fixed output (3), and missing dynamic forwarding (822).
Digest controls reject 580 single-byte changes and a truncated body; seven
dispatch-entry changes differ from the required original table. These are
reconstruction/corpus checks and integrity controls, not target differential execution.

Two fresh objects agree byte-for-byte. The complete source writer is **512
bytes versus 580 target bytes**. `fresh.hex` and `comparison.json` retain the
unmodified candidate, object/body hashes and all seven source RELA fields.
The source uses a different safe enum, an explicit callback and Result error.
Its relocation edges include table data, memset, memcpy and RawVec growth;
the target has the direct dynamic tail edge and panic/formatter edges instead.
This is an extent mismatch: no aligned-byte percentage, masks, target-byte
transplants, relocation placement or identity credit. Transitive callee and
allocator identity remain separate obligations.

## Reproduce and verification

From repository root, no arguments, no tracked-file rewrites:

```sh
python3 research/work-items/RE-010-i3917-bridge-rebuild-token-word-writer/replay.py
cargo test --offline --locked -j 2 --manifest-path src/node115-bridge-word-flatten/Cargo.toml
make doctor verify > work/worker32-r8/doctor-verify.log 2>&1
make reproduce > work/worker32-r8/reproduce.log 2>&1
make verify > work/worker32-r8/final-verify.log 2>&1
```

Linux x86-64; rustc 1.95.0 (`59807616e`, LLVM 22.1.2), Capstone 5.0.7,
pyelftools 0.33. Rust builds are sequential, edition 2021, optimization 3,
overflow checks enabled, checkout prefix remapped to `.`. No new dependencies.
`validation.txt` preserves focused output. Doctor/verify, reproduce, three
existing crate tests and the replay passed. A separate relocated minimal tree
containing the packet, new module, existing ELF readers and authenticated target
also passed the same no-argument replay with identical object hashes.
Initial rustfmt failed on a one-level-too-high harness path; the path was fixed
before compiling and all checks then passed. The pre-commit whitespace check also caught a trailing blank line in the
validation log; it was removed and the check rerun. No failing check was bypassed.
Coordinator owns the final full suite/catalogue validation.

Remaining gaps: root export, enclosing encoder integration, dynamic-tail callee
integration, native panic/allocator behavior, raw ABI and whole-ELF identity.
Next question: recover an integrated writer with the native descriptor layout
and dynamic-tail edge while preserving all ten normalized/raw tag contracts.
