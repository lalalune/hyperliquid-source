# RE-011 #3918: precompile result string writer

Component: evm. Sole target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `b2ebe0cd1` on `codex/next-nine-34`; fetched and inspected newer
`c1a646cce` before implementation. Independent MIT Rust; no gate change.

## Missing implementation and overlap

The registered `node115-read-precompile-result` crate's human-readable bytes
adapter exposes `write_string` only as a trait requirement. This increment adds
`result_string::append_result_string` in its existing `src/lib.rs`. It implements
the concrete writer called at `0x531cd9d`, leaving the existing binary result
API unchanged. No new crate, dependencies, registry or shared alt-chain edits.

Reviewed latest main, prior worker branches (including scalar hex recovery
`07c2c9ef2`, already pending integration), component/seed records (no inferred
seeds), prior envelope/bytes/binary-result packets, and the existing
`RE-001-msgpack-write-str-cf5d0-115` packet. That packet establishes the original
writer's semantics but supplies no Rust recovery. Its observations are reused,
not claimed as new discoveries. The new contribution is executable Rust and
an instruction-derived comparison covering the complete writer body.

## Original observations

All addresses are ELF VAs. The replay verifies the whole capture, actual FDE
`[0x57cf5d0,0x57cf85a)`, its 650-byte hash and complete 173-instruction decode.
Every local branch target is an instruction boundary. `observations.txt` retains
this bounded body and original bytes. The containing adapter FDE is independently
located and decoded to confirm its direct call at `0x531cd9d`; this is a selected
inbound edge, not a new exhaustive xref census. `report.json` records all nine
outbound calls: eight reserve calls to `0x5963a10` and one indirect copy.
The copy slot `0x64df508` is checked against the actual R_X86_64_GLOB_DAT (6)
relocation, symbol `memcpy`, addend zero. No relocation operands are masked.

Observed input: RDI points to capacity/data/length at offsets 0/8/16, RSI is
the input pointer and RDX its byte length. Low 32 length bits select fixstr
below 32, str8 below 256, str16 below 65536, otherwise str32. Length fields
are big-endian. Marker, length field and payload have separate reserve checks;
reserve receives full additional space, not its shortfall. The payload uses
the full 64-bit length. Empty payload skips memcpy. Normal return is RAX=2,
RDX=0. The safe Rust API returns unit and does not expose native result layout.

## Comparison and controls

The repository's existing instruction interpreter runs the actual decoded
writer with only reserve and memcpy modeled. Reserve asserts descriptor,
current length, additional-space need and alignment/element size (both 1),
then provides max(2*capacity, length+additional, 8). Copy validates addresses,
length and available space. Caller-saved registers are poisoned by the engine.
These primitive models are explicit assumptions, not recovered allocator/libc
identity. Only newly compiled independent Rust executes natively.

516 cases compare complete output bytes and final capacity. Inputs cover
0/1/2/15/30/31/32/33/254/255/256/257/65535/65536/65537 bytes, ASCII including NUL
and two-byte UTF-8, 0/3-byte preserved prefixes and spare capacity around each
header/payload boundary. All 173 original instructions are reached. Original
reserve/copy traces and output hashes are regenerated under ignored work/;
selected rows and the full case-record digest are retained in this packet.
Native Rust helper-call traces are not compared.

Two separately compiled optimized rlibs have identical hashes. Four separately
compiled wrong implementations fail: fixstr cutoff (36 cases), str8 cutoff
(36), little-endian length (324), and omitted payload (492). An in-memory
original-byte mutation changes the fixstr cutoff 32 to 33 and is rejected by
output comparison, independently of the digest check. Seven synthetic lengths
2^32 plus 0/31/32/255/256/65535/65536 confirm low-word headers with full-width
copy counts and final lengths. Their memcpy is suppressed; they are instruction
controls, not enormous Rust allocations. No captured bytes are executed or edited.

## Reproduce

From repository root, no arguments and no networking:

```sh
python3 -B research/work-items/RE-011-i3918-evm-rebuild-result-string/replay.py
CARGO_BUILD_JOBS=2 cargo test --offline --locked --manifest-path src/node115-read-precompile-result/Cargo.toml --target-dir work/worker34/result-string/cargo
CARGO_BUILD_JOBS=2 cargo test --offline --locked --release --manifest-path src/node115-read-precompile-result/Cargo.toml --target-dir work/worker34/result-string/cargo
cargo fmt --manifest-path src/node115-read-precompile-result/Cargo.toml -- --check
python3 -m unittest tests.test_evm_call_outcome_codec_115 tests.test_msgpack_write_str_cf5d0_115
```

Replay writes only ignored work/, compares the committed disassembly when
present, and prints the report. Python 3.12, Capstone 5.0.7, pyelftools and rustc
1.95.0 (59807616e) on Linux x86-64; Rust edition 2021, opt-level 3, source and
compiler working-directory remap to `/recovered`. Source/interpreter hashes
and compiler identity are in report.json. The probe creates synthetic fixtures;
no user/runtime data is used. See validation.txt for regression and baseline checks.

## Limits and next question

This closes one concrete writer implementation, not the complete human-readable
result path. Joining the independently recovered hex formatter, this writer and
the envelope remains required. SIMD formatting, allocation failure and unwind,
invalid native buffers, >4-GiB native Rust slices, native ABI, raw compiler/target
byte equality and whole-ELF identity remain open. The build hashes demonstrate
local reproducibility only. No normalization or identity credit is claimed.

An initial regression run failed because the earlier envelope replay copies
only lib.rs and envelope.rs. Moving the newly authored module inline fixed that
compatibility without editing earlier evidence. The bounded auxiliary fetch
returned 124; the original fetch succeeded. A second successful fetch attempted
to create an already-created branch and returned 128; it made no branch change.
These failures were retained and not treated as passes.
