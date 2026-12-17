# RE-005 #3912: extension-sequence reader rejection closure

Component: action-wire. Linux x86-64 hl-node **#115**, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base/reference: `b659f4b9efc79b7f76fd80ae79360d08b696bdea`.
Static inspection only; no captured execution, emulation or network use.
New model/checks are MIT. No registry, prior packet or gate edits.

## New result and overlap

The EVM-newtype packet left the complete 419-byte extension reader and its
payload semantics open (its published-crate candidate was 829 bytes).
This packet resolves a narrower but complete normal-return question: **can
that extension reader produce the required 32 bytes through its actual child?**
It cannot. The child produces at most one successful u8 (the nonnegative
extension tag); its next phase delivers a byte slice to a u8 visitor, which
constructs an error. This conclusion is conditional on helpers returning
normally; allocation failure/unwinding is not a successful decode.

This is an extension-sequence proof, not rejection of ordinary EvmTxHash input.
The parent `0x47aaa80` calls it only on its `_ExtStruct` path. Its known
EvmTxHash caller supplies a different name and normally bypasses that path.
The new result closes the dormant specialization's child-state contract and
prevents interpreting its apparent 32-byte success block as reachable through
this concrete child. No security claim or malformed-input exploitation is involved.

Current seed catalogue has zero inferred-address seeds. The byte shards already
compare `0x47d01f0` and `0x58732b0` as public dependency bodies; those comparisons
are not claimed as new. No `0x4e2f7a0` window was found. The linked JSON cleanup
at `0x1d92520` was excluded as already addressed. The previous ID-reader packet
is absent from this snapshot but preserved at `bf972cd7251b9cddaac7957003312de02fc7b0eb`;
all 47 of its recorded source input hashes remain unchanged. Its raw evidence
was not modified or restored over this snapshot.

## Original observations and derivation

All addresses below are original ELF VAs. Replay requires matching `.eh_frame`
and `.eh_frame_hdr` ranges, full instruction decoding, and internal direct CFG
branch destinations. Original body hashes, file offsets, complete direct CFG/
call lists, 21 selected instruction contracts and the seven-entry cleanup jump
table are retained in `observations.json`; this is bounded static analysis.

| FDE, exclusive end | Role and observed behavior |
|---|---|
| `0x4e2f7a0..0x4e2f943` (419 bytes) | Loop reads until 32 bytes; phase 2 before completion calls invalid-length. Child tag 9 means successful u8; other tags propagate error. |
| `0x47d01f0..0x47d0313` (291 bytes) | Reads phase at +12; phase 0 consumes one signed tag and writes phase 1. Nonnegative tag returns status 9. Negative tag calls the error constructor. |
| same child, phase 1 | Checks remaining length against u32 payload length at +8. Short input returns error without consuming payload. Otherwise consumes exactly that length, sets phase 2 and calls `0x58732b0`. |
| `0x58732b0..0x5873323` (115 bytes) | Byte-slice visitor forwards to `0x4892290`, with no alternate normal-return path. |
| `0x4892290..0x489232a` (154 bytes) | Every normal return stores error tag 6 at +0, distinct from successful child tag 9. Allocation/formatting internals are outside scope. |

The initial phase-0 tag EOF also errors. A preexisting phase 2 causes the outer
reader's invalid-length path before any child call. Thus normal initial phases
0/1/2 cannot yield 32 bytes: phase 0 takes at most two child calls, phase 1 at
most one, phase 2 zero. Other phase byte values are not valid modeled states.
The u32 length can be zero or maximal without changing the rejection result.

The general loop has a separate terminal rule at `0x4e2f852`: after 32 successful
bytes it probes once more unless phase 2, reports length 33 for an extra byte,
and drops a terminal child error before returning success. This rule is tested
with synthetic children but is **unreachable through the concrete extension
child above**. It is not asserted as whole-envelope acceptance behavior.

Bounded validated ownership edges are `0x5472432 → 0x47aaa80` and
`0x47aac8f → 0x4e2f7a0`, followed by the calls in the table. Parent FDE hashes
and EvmTxHash name bytes are checked. This is not a global/indirect xref census.
The reader object's offsets +16/+24, the child state +0/+8/+12, and source-model
layout are distinguished: the model's test Reader is not the original reader ABI.

## Independent Rust and actual comparison

`probe/src/lib.rs` independently expresses the complete outer loop with explicit
child/error-construction boundaries. Source-only helper replacements implement
the observed three-phase normal-return classification and consumption behavior.
They intentionally use synthetic error strings/length errors; exact diagnostics,
allocator behavior and error-object identity are not reconstructed.

Two fresh offline Rust 1.95.0 builds emit the same **341-byte** outer candidate,
versus the complete **419-byte** target. `comparison.json` retains the source
hash, full extent and actual compiler relocations. This is an **extent mismatch**:
no truncation, masks, placements, aligned-byte credit or identity claim. The
candidate uses external Rust helper declarations and is a compile/test model,
not a linkable production decoder or a recovered original type declaration.
The earlier 829-byte public-generic result remains unchanged in its prior packet.

The lock pins serde 1.0.229, rmp-serde 1.3.0 and rmp 0.8.14. Release options:
opt-level 3, overflow checks, no LTO, one codegen unit. Tests compare 12,544
combinations (all 256 tags × seven lengths × seven available lengths) against
the independently built, licensed rmp-serde `_ExtStruct` specialization using the
repository's MIT FixedBytes type. They also check synthetic consumption, empty
tag input, u32::MAX length, phase 2, and 1,155 abstract loop/error cases covering
all early stops, errors before completion, exactly 32 bytes, extra byte and
terminal error. The oracle is source code, **not target differential execution**.

## Replay and limits

From repository root, no arguments and no networking:

```sh
python3 -B research/work-items/RE-005-i3912-action-wire-ownership-ext-sequence/replay.py
(cd research/work-items/RE-005-i3912-action-wire-ownership-ext-sequence && sha256sum -c MANIFEST.sha256)
```

Replay pins reused parser/model inputs, checks the target digest, rebuilds twice
in temporary ignored work directories (at most two jobs), runs two Rust tests,
and checks the retained comparison. `--record` explicitly regenerates records;
normal replay does not edit evidence. Python -O retains checks. Requirements:
Python 3.12.3, Capstone 5.0.7, pyelftools 0.33, GNU binutils 2.42, cached locked
Cargo dependencies and rustc 1.95.0 (`59807616e`).

Twenty-one instruction mutations bypass the whole-file digest gate; eight
shortened/extended FDE controls and start/last-byte/exclusive-end checks guard
bounds. The controls validate evidence integrity, not native input execution.
`validation.txt` retains exact checks and failures. Repository verification is
blocked by a preexisting `src/clearinghouse/src/margin_tiers.rs` packet hash
mismatch; focused checks and reproduce pass. Full suite/catalogue are delegated
to the coordinator by the assignment, not claimed here.

Remaining gaps: full 419-byte compiler identity, concrete error formatting and
allocator/unwind closure, all indirect callers, ordinary fixed-byte payload
reader identity, and whole-envelope behavior. No gate change is requested.
Next useful work: reconstruct the concrete SeqAccess wrapper ABI to explain the
341/419-byte difference without opaque external child substitutions.
