# RE-009 / #3910: complete block-size estimator Rust candidate

Component: storage (embedded RocksDB dependency, not first-party attribution).
Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base and exact focused component/seed records: `inputs.json`.
No gates, registries, prior packets, or existing implementations changed.

## Gap and result

The existing `RE-001-block-builder-115` identified this estimator and supplied
static observations, but no Rust implementation or compiler comparison exists
in the inspected snapshot. The index/restart/annex recoveries implement encoding,
not this estimator. The prior worker's key-separator recovery is deliberately
not repeated or restored. This packet adds an independently authored MIT Rust
recovery of the complete estimator, including native input-field offsets,
corrupt/noncanonical flag controls and floating-point conversion cases.
It stays a packet-local candidate pending native builder integration.

**Complete-body comparison: 327 Rust bytes versus 253 target bytes, unmatched.**
Two compiler builds produce identical function bytes and relocation records.
No truncation, padding, normalization masks or byte-coverage credit is used.

## Static observations and ownership

Coordinates are original ELF VAs. `target.json` contains exact function bytes,
body digest, two FDEs and the five-byte incoming call. Replay validates these
against the full artifact, `.eh_frame_hdr` index and decoded `.eh_frame` entries:

- Estimator: `0x6129b10..0x6129c0d`, FDE section offset `0x3700a8`.
- Caller: `0x613ba90..0x613bb3d`, FDE section offset `0x3717e0`.
  Direct call `0x613bafc -> 0x6129b10` feeds the caller's size comparison.
  This corroborates the earlier block-builder/flush-policy attribution, not a
  new exhaustive caller or vtable census. Both FDEs decode fully, and internal
  branch destinations are instruction boundaries.
- Native estimator reads estimate +0x40, signed counter +0x48 and signed interval
  +0; delta byte +5; annex enable +0x80, utilization +0x70 and bucket count +0x78.
  Key and value slice lengths are at +8; data pointers are never dereferenced.
- Key/value length loops shift RCX/RDX by seven, at full **64-bit width**.
  Calling them varint32 lengths (as in the earlier narrative) loses behavior
  above 2^32. Rust preserves the observed width, without claiming that such
  enormous input slices can be allocated or encoded as valid blocks.
- The non-restart, nonzero-delta branch halves the value length. For key length
  <=127 it returns at `0x6129bff` before testing whether the delta byte equals
  exactly one. For longer keys, `0x6129b9a` distinguishes one from other
  nonzero bytes and adds value-length groups for those other values. This
  noncanonical-flag distinction is covered by explicit fixtures and a mutant.
- Annex contribution requires a nonzero enable byte and utilization >0; NaN,
  zero and negatives skip it. CVTTSD2SI produces a signed 32-bit truncation;
  invalid conversion under masked FP exceptions yields INT_MIN. OR with one,
  low-16-bit truncation, then +2 produces the contribution. Integer totals wrap.
  This models returned values, not MXCSR flags or unmasked FP traps.

Names and class ownership are inherited leads corroborated by the bounded
call/field analysis; original source types and the complete C++ object remain
inferences. The candidate struct exposes only observed fields and reserved
padding, and is not a complete ABI-compatible C++ object implementation.
No upstream source was copied. No captured instruction was run or emulated.

## Compiler, calls and relocations

`replay.py` builds `recovered.rs` directly with rustc 1.95.0
(59807616e, 2026-04-14), edition 2024, opt-level=3, panic=abort,
codegen-units=1, emit=obj. Linux x86-64; Python 3.12.3, pyelftools 0.33 and Capstone 5.0.7
were used. Exact commands are executable in the replay. Tests also compile
at opt levels 0 and 3, both with overflow checks enabled.

`comparison.json` keeps complete extents, body hashes, all direct branches and
actual ELF relocations; `target.asm` and `source.asm` retain compact function
instructions. The target has no calls, external tail transfers, RIP-relative
constant references or dynamic relocations within this body. The Rust candidate
also has no calls or external tails, but has three R_X86_64_PC32 data relocations
at offsets 0x24, 0x34, 0x56, each addend -4. Their .rodata.cst8 values are
-2147483648.0, 2147483647.0 and 2147483648.0 respectively. The first/last bound
the conversion; the middle is introduced by Rust's saturating float cast.
These source-only constants are preserved and are not masked as equivalent
relocations. This explains part of the different compiler strategy; instruction
scheduling, branch structure and target ENDBR64 also differ. No whole-ELF or
helper/data identity claim follows from the value tests.

## Reproduce and controls

From repository root, no arguments, no network:

```sh
python3 research/work-items/RE-009-i3910-storage-rebuild-size-estimate/replay.py
```

Replay authenticates its manifest and full target digest, checks both indexed
FDEs and the caller, runs five tests in each mode, compares two independent
compiler outputs, rejects six compiled source mutants and rejects all 253
single-byte corruptions of the target body. The latter are authentication
controls, not claims of semantic corruption detection. Source mutants alter
halving, signed restart boundary, short-key noncanonical handling, 64-bit width,
odd bucket rounding and utilization zero handling.

Tests include 2,880 Cartesian branch/length combinations per mode; 127/128,
16383/16384 and every higher seven-bit boundary through bit 63; u64 wrap;
negative/extreme signed counters; flags 0/1/2/255; odd/even and low-16-bit bucket
wrap; NaN/infinities; and signed conversion boundaries. Slice pointers are null
in fixtures because only lengths are read. Malformed physical block decoding
is outside this estimator's input contract. These are static-derived expected
values, not differential execution against the target.

`validation.txt` is original successful offline output. `--record` was used
only to write the initial comparison and assembly exports. Normal replay
requires exact equality to the committed records. Output binaries exist only
in temporary directories under ignored work/ and are deleted afterwards.
The same no-argument replay was also run from two isolated absolute checkout
roots under work/w6-size-paths/{first,second-longer-root}, each containing only
this packet and a copy of the required target artifact. No historical Git
objects, project tooling, shared crates or changing catalogues are needed.

`make doctor` and `make verify` passed before editing; final verification and
`git diff --check` passed. Verbose repository-check logs stay under work/.
No inventory/literal interpretation changed, so make reproduce is not required.
Full-suite/catalogue checks remain coordinator-owned.

## Limitations / next question

The original broad RE-009 database lookup and snapshot acceptance criteria
remain open. This is one recovered estimator, not a block reader, integrated
writer, full storage identity, or new accepted gate. Function identity remains
unmatched, and real constructor state / caller integration, object lifetime,
FP environment and the flush policy's remaining branches are not recovered
here. Next: recover that complete flush-policy caller and compose its decision
with this estimator, retaining the raw comparison mismatch.
