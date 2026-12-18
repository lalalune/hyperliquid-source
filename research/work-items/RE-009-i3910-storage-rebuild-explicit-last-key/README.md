# RE-009 / #3910: block append with a caller-supplied previous key

Component: storage, embedded RocksDB dependency behavior (not first-party Rust
attribution). Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `75ac873a2a21732445f18a81b10253ae1b1e398e` (coordinator w16).
New MIT implementation: `candidate.rs`. No shared sources, pins, registries,
prior packets or gates are changed.

## Gap and dependency review

The existing RE-001-block-builder-115 explicitly excludes the body of
AddWithLastKey. The restart-encode recovery implements the sibling Add, which
owns a previous-key member; index-candidates supplies candidate values. Neither
recovers this explicit-previous-key operation. Searching existing packet Rust
and README files for 0x612a500/AddWithLastKey found only the RE-001 lead.
Prior flush-policy work is deliberately not repeated or restored.

`inputs.json` saves the exact storage component and empty digest-bound seed
records consulted, plus the exact source hash of the reused MIT annex helper
`src/node115-db/src/block_reader/hash_index.rs`. This helper is unchanged;
replay copies it into scratch for compilation. It depends only on std and
was previously validated by storage-rebuild-hash-annex-restore. No manifest-
pinned source is edited. Its existing hash/annex behavior is not new credit.
No entire crate, catalogue or shared registry is a permanent replay input.

## Original observations

Addresses are original ELF VAs. `target.json` authenticates the complete FDE
`0x612a500..0x612a7e7` (743 bytes), actual .eh_frame record offset and file
position, original bytes, all control transfers, RIP operands, three helper
FDEs/body digests, and a decoded incoming direct-call site. Replay decodes the
full body and validates every internal branch destination. `target.asm` is the
compact raw disassembly. The .text E8 scan confirms candidate calls only after
decoding their containing FDE; this is not an indirect/vtable or tail census.

- RCX supplies the previous-key slice, R8 the delta-value slice; RDX supplies
  the absolute value. The object's last-key member is neither read nor written.
- Signed counter +0x48 >= interval +0 causes a restart, pushing the **low u32**
  of buffer length, adding four to estimate +0x40 and zeroing the counter.
- Otherwise, nonzero share byte +4 permits prefix comparison, bounded by the
  minimum of explicit previous-key length, new-key length **and current buffer
  length** (0x612a6b0..0x612a6c1). An empty buffer forces zero sharing even when
  the supplied previous key matches. This cap is absent from the sibling Add.
- Nonzero delta byte +5 emits two u32 varints; zero emits a third, the low u32
  absolute-value length. Full key suffix and selected value bytes are appended.
  Delta is selected only for nonzero shared length and nonzero delta flag;
  an empty delta is accepted without fallback. Flags 255 behave as nonzero.
- After all three appends, nonzero annex byte +0x80 and increment +0x70 >0
  invoke 0x612ca80 on key length minus eight, restart-count minus one. Zero,
  negative and unordered increments skip it. Unlike sibling Add, this helper
  call is **after** appending entry data. The finished byte is not a guard.
- Estimate adds the buffer growth using wrapping u64 arithmetic; counter adds
  one at 32-bit width. The C++ string append checks subtract the existing length
  from 0x3fffffffffffffff at unsigned width. `append_fits` preserves that
  subtraction, including its behavior for an over-limit corrupted length.

Naming/ownership is an inference corroborated by the prior BlockBuilder seed,
common offsets and shared callees. These observations do not establish the
original C++ class/vtable or private Rust source.

## Rust recovery and comparison

The candidate recovers the complete normal-return operation using safe Rust
Vec ownership and the existing annex helper. It accepts explicit previous-key
bytes and leaves stored-last-key/finished state untouched. It retains signed
restart comparison, header narrowing, noncanonical flags, wrapping estimate,
annex gating and state changes. Its annex increment field and configured helper
must describe the same logical builder for normal use; gate tests deliberately
vary the exposed field independently. No captured target code is executed or
emulated, and no unlicensed source or machine bytes are used to build Rust.

**One full Rust symbol: 1,730 bytes; one full target FDE: 743 bytes; unmatched.**
No truncation, padding, normalization masks, raw equality or identity credit.
Two builds produce identical function bytes and relocation records.
`comparison.json` and `source.asm` retain the complete compiler result.
Rustc 1.95.0, edition 2024, opt-level 3, panic abort, one codegen unit,
Linux x86-64 emit=obj; exact commands are in replay. Source paths are remapped.
Python 3.12.3, pyelftools 0.33, Capstone 5.0.7 and GNU objdump 2.42 were used.

Native call edges reach varint encoder 0x61bd410, restart-vector growth
0x612a020 and annex Add 0x612ca80. Three PLT targets are resolved through actual
JUMP_SLOT relocations: C++ string append, length_error and stack_chk_fail.
There are no dynamic relocations inside the target body; its one RIP reference
is the error-message address. Rust has 26 relocation operands: GOTPCREL calls
to allocation/growth/deallocation, memcpy and panic helpers, plus PLT32 local
helper and PC32 diagnostic-data references. Exact symbols, section identities,
addends, sizes and values are recorded, including unnamed section symbols.
The annex/hash logic is inlined in the Rust candidate. These calls/data are
accounted for, **not** proven equivalent to the C++ allocator, stack protection,
exception handling, string ABI or helper implementations. Rust's Result and
slice ABI differ from the native object/slice ABI; integration remains open.

## Replay and controls

From repository root, no arguments and no network:

```sh
python3 research/work-items/RE-009-i3910-storage-rebuild-explicit-last-key/replay.py
```

Replay checks MANIFEST.sha256, the precise helper hash, full artifact digest,
FDE/CFG/call records, compiler comparisons and boundary tests. It compiles four
tests each at opt levels 0 and 3 with overflow checking enabled. Each mode
checks 1,125 branch combinations plus prefix/varint lengths 0,1,127,128,16383,
16384; empty delta, signed counter extremes, estimate wrap, preserved members,
annex restart counts 0/1/254/255, noncanonical flags, NaN/infinity/signed zeros,
and exact/one-over append capacity. Nine compiled mutants alter restart
comparison, buffer cap, header mode, value selection, annex zero gating,
estimate growth, restart index, capacity comparison and internal-key tag removal; all must fail. A five-key annex fixture checks tag exclusion and bucket collisions.
All 743 single-byte body corruptions fail authentication, not semantic tests.

An active annex with a key shorter than eight returns an authored error before
mutation; native code instead assumes a valid internal key and subtracts eight
without a guard. The tests preserve this explicit safety/ABI gap. Impractically
large slices, allocation failure, C++ exception partial mutations, input aliasing,
MXCSR effects and whole-database behavior are not validated. Expectations come
from static analysis, not differential target execution.

`validation.txt` records successful output. No-argument replay also passes from
two different absolute roots, each containing only this packet, the one pinned
helper source and target artifact. Python independently compares staged source
hashes and checks repository-relative source paths. No historical Git objects,
Cargo registry hash or machine-specific Cargo path is needed.

`make doctor` passed. Baseline and final `make verify` stop at the existing
`../../../src/node115-base/src/l1_map.rs` packet digest mismatch; the coordinator
owns that conflict. It was not bypassed or modified. `git diff --check` passes.
No inventory/literal analysis changes; make reproduce is not applicable.
Full suite/catalogue checks remain coordinator-owned. No gates change.

Next: integrate this explicit-previous-key operation with the caller and resolve
native object/allocation/exception behavior before any full identity claim.
