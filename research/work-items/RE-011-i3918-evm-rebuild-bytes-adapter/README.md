# RE-011 #3918: read-precompile bytes adapter

Component: evm. Target: Linux x86-64 hl-node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base: 265c5af9d02c12e05583a7797490607c73436400.
Fetched and inspected origin/main a3b36188d; no checkout, merge, rebase or push.
New code is independently authored MIT Rust. No acceptance gate changes.

## Bounded gap and overlap

The prior result-envelope packet leaves 0x531cd60 as a stub. This increment
recovers that adapter in the existing registered EVM crate,
src/node115-read-precompile-result/src/lib.rs (bytes_adapter module). It establishes mode
selection, argument widths, payload copying, reservation, cleanup and result
handling. Actual formatter/header/string implementations remain separate.

Inspected current components and empty inferred-seed catalogue, prior envelope
and evm-call-outcome-codec-115 packets, address references in research packets
and byte-window records, and the fetched main diff for EVM/precompile files.
The gas helper 0x57cfd20 already has substantial prior recovery, so it was not
duplicated. No 0x531cd60 implementation/comparison was found. Main changes in
these paths only omit the not-yet-integrated prior envelope increment.
Alt-chain, shared registries, previous packets and manifests are untouched.

## Original observations

All addresses are ELF virtual addresses. replay.py authenticates the entire
capture and exact body hash, checks FDE [0x531cd60,0x531ceab), decodes all
331 bytes / 95 instructions, and validates every local branch destination.
observations.txt retains this bounded body with bytes, not a whole-node dump.
The direct call at 0x5af57cb is checked against the containing envelope FDE
[0x5af5570,0x5af5af6) and its linear decode. This is one verified inbound edge,
not an exhaustive xref census.

Observed ABI: RDI is the result destination; RSI points to a value whose data
pointer and length are at +8/+16; RDX points to a serializer with capacity,
buffer pointer and length at +0/+8/+16 and a mode byte at +0x1a.
The implementation exposes safe Rust types, not this native calling convention.

- Nonzero mode calls formatter 0x58603e0, whose returned descriptor supplies
  capacity/pointer/length at +0/+8/+16. String writer 0x57cf5d0 receives the
  pointer and length and returns a status in RAX and error payload in RDX.
  Status 2 succeeds. Other statuses produce [0x8000000000000000, status, payload].
  Owned formatted storage is freed after either success or error when capacity
  is nonzero. The landing pad also frees it before calling _Unwind_Resume.
- Zero mode calls 0x57cf350 with EDX = low 32 bits of the input length.
  Its stack result uses status 2 for success and two words for failure.
  Failure returns immediately with the same outer error tag.
- After a successful header, remaining capacity is computed using the updated
  serializer length. Reserve 0x5963a10 is called only when full-width input
  length exceeds spare capacity, with old length, full additional length,
  alignment 1 and element size 1. Length is reloaded after reserve.
- A nonempty payload is copied, then the full input length is added to output
  length. Empty payload skips copying. Success writes only 0x8000000000000004
  to the result; the other two result words remain untouched.
- Copy slot 0x64df508 has R_X86_64_GLOB_DAT (6), symbol memcpy, addend zero.
  Cleanup slot 0x64df4a0 has R_X86_64_RELATIVE (8), addend 0x635de30.
  replay.py checks both relocation records; their implementations are not
  reconstructed here. Direct call targets remain unmodified.

The name human_readable is an inference from the formatter/string branch.
The formatter's inspected entry allocates space for a prefixed representation,
but its complete encoding and accelerated path are outside this increment.

## Rust recovery and replay

BytesWriter expresses the unresolved helper boundary. write_bytes implements
the recovered control flow and error mapping; an owned associated Formatted
value uses Rust drop semantics. Valid buffers require length <= capacity,
reserve must satisfy the request or not return, and append_reserved must not
grow. Valid mode values are 0/1. No dependencies or Cargo.lock changed. The module is inline so the prior
envelope replay can continue copying its original two source files.

From repository root on the authorized Linux checkout, offline:

    p=research/work-items/RE-011-i3918-evm-rebuild-bytes-adapter
    python3 "$p/replay.py" > work/worker34/replayed-bytes-report.json
    CARGO_BUILD_JOBS=2 cargo test --offline --locked --manifest-path src/node115-read-precompile-result/Cargo.toml --target-dir work/worker34/cargo
    CARGO_BUILD_JOBS=2 cargo test --offline --locked --release --manifest-path src/node115-read-precompile-result/Cargo.toml --target-dir work/worker34/cargo
    cargo fmt --manifest-path src/node115-read-precompile-result/Cargo.toml -- --check
    python3 -m unittest tests.test_evm_call_outcome_codec_115
    make doctor verify > work/worker34/followup-doctor-verify.log 2>&1
    make reproduce > work/worker34/bytes-reproduce.log 2>&1
    make verify > work/worker34/bytes-final-verify.log 2>&1

Python 3.12, Capstone 5.0.7, pyelftools, and rustc 1.95.0
(59807616e 2026-04-14). Rust builds use edition 2021, opt-level 3 and an explicit
source-path remap to /recovered. Two separately compiled rlibs have equal
SHA-256 values. Only newly authored Rust executes natively. The capture is
statically interpreted by the existing instruction interpreter, with a local
extension preserving the string helper's RDX return through caller-save poison.

All 2,280 Rust/original comparisons pass: lengths 0,1,2,15,16,31,32,255,256,1024;
initial lengths 0/3; spare-capacity boundaries; both modes; statuses 0,1,2,3 and
u64::MAX; allocated/zero-capacity formatted descriptors. Comparisons cover
output bytes, final capacity, meaningful result words and ordered helper calls.
Header/string stubs deliberately append distinguishable partial-output markers
even on errors; these are fixture bytes, not claimed MessagePack encodings.
Zero-capacity formatted results are injected branch controls, not a claim that
the actual formatter produces them. Full rows remain in ignored work/; selected
rows and their aggregate hash are retained here.

Four wrong Rust implementations are rejected: inverted mode (2,280),
reserve-on-equality (48), wrong outer error tag (1,824), omitted payload (212).
A scratch target-byte mutation JA -> JAE is also detected. Four synthetic
header-error inputs around 2^32 and at 2^63-1 establish argument truncation
without allocating huge slices; these are instruction-level controls only,
not native Rust large-allocation tests. The 27 existing oracle tests, five
debug and five release crate tests, formatting, doctor/verify and reproduce
pass. The unchanged prior envelope replay also passes all 2,112 cases and
its four mutation controls with the new module present. See validation.txt and report.json.

Development failures were corrected before the passing replay: a mistyped
caller displacement assertion, unequal rlibs caused by differing source paths
(fixed with explicit remapping), and a missing decode cache on the scratch
mutation image. A controller heredoc failed with "no space left on device";
the same authorized ./run helper accepted a quoted command, so no local files
were changed and remote work continued. An intermediate make verify caught
a stale README digest while this packet was still being edited; its manifest
was regenerated before final verification. No failures were bypassed.

## Limits and next question

Normal paths cover 86/95 instructions. The nine unwind-landing-pad instructions
are decoded but not interpreted by these cases; panic cleanup is not a tested
native-ABI claim. There is no native byte comparison, normalization mask,
link-placement equivalence, whole-ELF identity or full-scope gate claim.
The rlib hashes prove reproducible local builds, not target byte equality.
Concrete formatting, header/string encodings, allocator/OOM behavior, actual
helper partial writes and complete integration with the envelope remain open.
Next: join the established header/string helper implementations to this
adapter and compare the complete result serializer without marker stubs.
