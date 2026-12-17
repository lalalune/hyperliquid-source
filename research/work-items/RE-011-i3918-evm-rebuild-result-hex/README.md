# RE-011 #3918: read-precompile result hex formatter

Component: evm. Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `6668ecc362b0309e9f614cc91c16b83df7a8d340` on `codex/verified-round7-34`.
Pre-commit fetch reached `432db8c93`; no changes in either implementation file. New Rust and replay code are
independently authored, MIT. No gate changes or captured execution.

## Gap and scope

The bytes adapter's human-readable path calls a formatter still absent from
active Rust. This adds `evm::result_hex::format_result_bytes` in the existing
registered crate. The earlier hex packet under
`evm-family3-typed-envelope-115/encoders/hex` recorded instruction pins and
same-author arithmetic witnesses, explicitly not instruction interpretation.
This increment supplies actual Rust and a fresh instruction-derived oracle,
including initializer and failure-boundary controls. It does not duplicate
that packet as a new identity claim.

Reviewed latest main, `git log --all`, components and seed catalogue (no inferred
seeds), prior envelope/bytes-adapter packets, the existing hex packet, and
`RE-002-node115-bit9-arms`. Pending commit `877aedca7` adds binary encoding to
`node115-read-precompile-result/src/envelope.rs`; this change avoids that file
and all prior worker implementation files. The new public helper is exported
from `src/evm/src/lib.rs`; joining it to a concrete `BytesWriter` and string
encoder is still required. No dependency or manifest changes.

## Original observations

ELF virtual-address FDE `[0x58603e0,0x5860563)` contains 387 bytes and 104
instructions. Replay verifies the whole capture, exact body hash, actual FDE,
complete linear decode and all internal branch destinations. `observations.txt`
retains the whole bounded body with instruction bytes and a verified direct
call at `0x531cd88` in adapter FDE `[0x531cd60,0x531ceab)`. This is one inbound
xref, not complete caller closure. The envelope reaches that adapter at
`0x5af57cb` as established by the earlier packet.

Observed arguments: RDI output descriptor, RSI input pointer, RDX length.
The allocation request is `(2 * length + 2) mod 2^64`; zero and signed-negative
results go to failure boundaries. Normal scalar output starts with bytes
`30 78`, followed by high then low nibble characters from the sixteen bytes
at `0x455d40`, verified as `0123456789abcdef`. The paired loop handles even
prefixes; the odd final byte has its own path. Empty input still allocates two
bytes and emits `0x`. Output capacity/pointer/length are stored at +0/+8/+16.

Feature data slot `0x64dfa60` relocates to `0x6500098`; zero calls initializer
slot `0x64dfa68` (addend `0x5cadd50`). Bit `0x200` dispatches to `0x4ef75a0`,
which remains outside this scalar comparison. The scalar-only policy is an
explicit replay input, not a claim about the actual machine's CPU features.
Allocation slot `0x64df480` resolves to `0x6355830`; allocation-error slot
`0x64df498` to `0x141e264`; zero-size failure slot `0x64df520` to `0x1681da0`;
cleanup slot `0x64df4a0` to `0x635de30`. All six actual R_X86_64_RELATIVE records
are checked, with no relocation normalization. Their bodies are not recovered.

## Implementation and comparison

Rust uses a checked output length, preallocated String, prefix and nibble
lookup. The interface accepts valid Rust byte slices; it does not expose the
native descriptor or reproduce invalid-slice/wrapped-size behavior. Overflow,
OOM and panic/unwind handling are explicit non-equivalence areas.

The packet-local Capstone interpreter decodes original instructions, evaluates
register-width operations, flags, branches and memory, and poisons caller-saved
registers after helper calls. Allocation is a scratch-memory stub. Feature
initialization returns a declared scalar feature word; failure calls stop at
the boundary. This is static interpretation, not execution of captured code.
Only freshly compiled independent Rust runs natively.

584 Rust/original output comparisons pass: empty input, all 256 singleton
bytes, all 256 three-byte complement patterns, lengths 2 through 65 and
127/128/129/255/256/257/1024. Thirty-five additional cases pass through lazy
feature initialization. Four synthetic failure controls check null allocation
at lengths 0/5, the signed request boundary at `2^62-1`, and zero wrapped size
at `2^63-1`; these do not allocate enormous Rust slices. Overall the oracle
visits 92/104 instructions. The remaining twelve are SIMD dispatch and unwind.

Four compiled wrong implementations are rejected: uppercase digits (479
mismatches), wrong prefix (584), wrong high nibble (551), omitted last byte
(583). A scratch target mutation changing the odd-byte nibble shift from four
to three also fails output comparison, without relying on the digest guard.
Two fresh optimized library builds have identical SHA-256; report.json records
source, body, output and build hashes. This is not target machine-byte equality.
No native byte mask, linked placement or whole-ELF identity is claimed.

## Reproduce

From repository root, offline, at most two build jobs:

```sh
python3 research/work-items/RE-011-i3918-evm-rebuild-result-hex/replay.py
CARGO_BUILD_JOBS=2 cargo test --offline --locked --manifest-path src/evm/Cargo.toml --target-dir work/w34-round7/cargo
CARGO_BUILD_JOBS=2 cargo build --release --offline --locked --manifest-path src/evm/Cargo.toml --target-dir work/w34-round7/cargo
rustfmt --edition 2021 --check src/evm/src/result_hex.rs
make doctor >work/w34-round7/doctor.log 2>&1
make verify >work/w34-round7/verify.log 2>&1
make reproduce >work/w34-round7/reproduce.log 2>&1
```

Replay needs no arguments, writes only ignored `work/w34-round7/result-hex`,
and checks the saved disassembly. Tools: Python 3.12, Capstone 5.0.7,
pyelftools, rustc 1.95.0 (59807616e), edition 2021, opt-level 3, source prefix
remapped to `/recovered`. Cargo uses the existing lockfile. See validation.txt
for exact outcomes. Initial development probes exposed a forbidden scratch
write in the old interpreter, then an rlib filename restriction and unequal
rlibs with different output basenames; the packet uses an explicit feature
read boundary and identical build basenames. All were corrected before replay
passed; no checks were bypassed.

Next: close the accelerated helper and unwind behavior, then join this formatter
with the concrete string writer and result adapter. These remain open alongside
native ABI, allocator policy, integration and whole-component identity.
