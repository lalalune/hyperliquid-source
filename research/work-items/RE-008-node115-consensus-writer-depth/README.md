# RE-008 · What lies behind the block timestamp, signature queues and cleanup pointers?

This is an offline reconstruction for consensus on Linux x86-64 node #115,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The source base is `043140db1f03cf49f10d462436a5f385ad28abb3` with the
local [writer](../RE-008-node115-consensus-signing-bindings/README.md)
and [direct reference](../RE-008-node115-consensus-referenced-helpers/README.md)
packets. All addresses below are ELF virtual addresses.

## Evidence

Change types: non-ui

Test results: [Offline log](validation.txt) and [independent queue cases](queue_tests.rs).
Only the reconstructed Rust tests and build tools ran. There was no execution
of captured software, networking, key use or chain action.

Proof of change: [Full comparisons](records.json) index
[unlinked object sections](bodies.bin) by offset. Identical sections share
storage. Each record compares the whole STT_FUNC section with a complete
target FDE. Of 5,131 bytes, 4,836 match before relocation. All 4,783
bytes outside the 87 four-byte object relocations match. Applying S + A − P
to those fields produces 5,131 equal bytes at the selected addresses.
That calculation uses the observed target layout. It does not infer the
original linker layout or build profile.

Runtime logs: [validation.txt](validation.txt) includes build and test
results and the sequential suite checkpoint. [Pending comparisons](pending.json)
retain the full original source bytes, target hashes and offsets for the
three timeout queue writers.

| Scope | FDEs | Target bytes | Registry attribution |
| --- | ---: | ---: | --- |
| Calendar projection and encoding | 3 | 780 | Consensus |
| QC signature queue writers | 3 | 1,304 | Consensus |
| Direct cleanup references | 7 | 683 | Compiler and library dependencies |
| Additional cleanup callees | 11 | 2,364 | Compiler and library dependencies |

The prior snapshot contains 300 distinct FDEs reached through the 2,467
references in the 258 selected consensus windows. Thirteen new comparisons
bring the direct count from 225 to 238, or 68,116 of 121,063 target bytes.
The remaining 62 comprise 4 known B-tree extent differences, 3 timeout
queues and 55 other FDEs. The additional 11 cleanup callees are outside
this denominator. No component completion or ELF identity gate is requested.

## What the bytes establish

The calls at 0x5966ed3, 0x5967103 and 0x5967323 respectively reach
0x4ecaa90, 0x4ecaba0 and 0x4ecacb0. Each recovers the signed year by
shifting the first 32-bit word right arithmetically by 13, masks the ordinal from
bits 4 through 12, and ignores the four flag bits. Negative completed-year
counts are moved forward by whole 400-year cycles and compensated by
146,097 days per cycle. The upper 32 bits supply seconds since midnight.
The writers subtract 719,163 days before widening and multiplying by
86,400. They emit zigzag seconds, then the unmodified subsecond word.
The borrowed sink dereferences the pointer at +16. The other two take the
address of the inline writer there.

The [certificate caller projection](../../../src/node115-certificate-caller/src/packed_time.rs)
is compiled directly into the comparison. It accepts preconstructed words
and performs no date validation. [Calendar tests](../../../src/node115-certificate-caller/tests/packed_time.rs)
check all 524,288 signed year fields against independent floor division.
The [consensus tests](../../../src/node115-consensus/tests/signing.rs) use
the packed 1969-12-31 input for the existing block preimage and digest
and change the date to check sensitivity. The writer tests cover compact
integer boundaries and a checked count overflow after a partial write.

At 0x58265d0, 0x58275b0 and 0x5827400 the two halves of a wrapped deque
are consumed in order. The stride is 96. Twenty address bytes precede
the 64 bytes of limbs at +24 and the recovery byte at +88. The callee
receives a view containing two copied 32-byte arrays and a reference to
the recovery byte. The timeout layout instead has a 104-byte stride,
an additional compact u64 at +24, limbs at +32 and recovery at +96.
Both logical queue forms pass the same wrap, duplicate key, empty and
integer-boundary checks. In the recorded builds, the timeout buffer
at 0x58263c0 and count at 0x58267a0 have 184 and 154 non-relocation
differences. The borrowed count at 0x5827c90 has 476 source versus
480 target bytes. No machine-code credit is taken for those three.

The six references below start at LEA instructions in the earlier
operand inventory. Each source trait object contributes a 24-byte prefix
with an R_X86_64_64 relocation to its destructor and size and alignment
words. Each target prefix has a corresponding R_X86_64_RELATIVE pointer.
The target callbacks, size and alignment are verified separately. The
empty source trait models only these prefixes. No trait method identity
is assumed.

| Caller PC | Prefix | Size / alignment | Drop FDE | Inferred ownership view |
| --- | --- | --- | --- | --- |
| 0x4f0ddd3 | 0x649fe78 | 8 / 8 | 0x4f35160 | Shared envelope |
| 0x4f0dcf6 | 0x649feb8 | 376 / 8 | 0x4f35b70 | Block |
| 0x5aa7a39 | 0x64ba9f0 | 376 / 8 | 0x5a59ae0 | Second block instance |
| 0x5966301 | 0x64b6aa0 | 104 / 8 | 0x5953240 | Quorum certificate |
| 0x5941639 | 0x64b6c80 | 144 / 8 | 0x59532f0 | Timeout certificate |
| 0x5941bfc | 0x64b6b20 | 24 / 8 | 0x5958390 | Vector of 32-byte items |

The seventh direct cleanup call at 0x4e0546f reaches 0x5a437d0. Its
40-byte entries each release a shared value at +32. The shared envelope
at 0x5a8d7c0 has its first block after two reference counts and an optional
block and QC pair at +0x188. The sentinel test in 0x5a59df0 distinguishes
the optional pair. The allocation size is 0x368. The block destructor
releases a vector and visits its parent at +24. Its non-owning tail is
opaque in this model. Duplicate parent, timeout, optional-QC and row
cleanups have separate actual call destinations. The unwind PLT reference
resolves to `_Unwind_Resume` and the allocation release slot 0x64df4a0
resolves to 0x635de30.

## Timeout queue comparisons

[The alternate tuple comparison](timeout.py) returns the result of the
second element directly in a temporary build of the encoding trait. This
is separate from the previous object comparisons. Both linked test
binaries pass the queue cases. The original failures remain in pending.json.
[The new records](timeout.json) retain the complete candidate bytes,
target hashes, all 14 object relocations, resolved calls, differing offsets
and the local argument traces. Two fresh compilations agree.

| Writer VA | Candidate and target bytes | Different bytes outside RELA | Argument spans as offsets from VA |
| --- | ---: | ---: | --- |
| 0x58263c0 | 525 | 19 | [292, 350) |
| 0x58267a0 | 489 | 19 | [275, 335) |
| 0x5827c90 | 480 | 28 | [237, 248), [264, 326) |

At the signature call, #115 forms the recovery byte address at row +96
in rax before copying the upper 32 bytes through rcx. The candidate
uses rax for that copy, then reuses it for the recovery byte address.
The borrowed writer also exchanges the order of the two loads from
encoder +16 and row +24 before the timeout value call.

All remaining differences lie inside those straight-line spans. For
the recorded register inputs the replay derives the same three call
arguments and the same ordered writes to the stack, including the
pointer at stack +112. It checks the register definitions, excludes
branches into the spans, decodes both sides, and rejects a one-byte
change to the recovery displacement. This is a local check assuming
valid readable storage and the observed row and stack layouts. It
does not prove the complete loop invariant, fault behavior, live state
beyond the call or byte identity. No extra masks or coverage are used.

## Three remaining source records

[Location replay](locations.py) compiles the two callers already present
in the 258-window snapshot. The [results](locations.json) check their
unlinked hashes, eight text relocations, linked bytes and three separate
24-byte Location records. These two callers add no new text windows.

| Instruction | Record | Path VA | Source coordinate |
| --- | --- | --- | --- |
| 0x4d3e20b | 0x649cd70 | 0x44ae86 | validator_stakes.rs, line 30, column 15 |
| 0x4d3e2d3 | 0x649cd58 | 0x44ae86 | validator_stakes.rs, line 26, column 15 |
| 0x5a71e3d | 0x64b8cf0 | 0x430c77 | heartbeat_tracker.rs, line 208, column 39 |

The path under node/src/consensus and the line and column are measured
inputs to the comparison. The source objects supply real absolute path
relocations. The target supplies the same strings through relative
relocations. Mutating each destination separately is rejected. This
accounts for the last three records after the earlier 22 data comparisons
and the independently checked writer overflow site at 0x64b0ef0.
These records identify callers. Their presence alone does not imply
a panic, a logging action or recovery of the original source.

The [validator caller](validator_stakes.rs) uses the prior clean-room
map and iterator types with working saturating sums, absent-key filtering
and strict widened three-to-two comparison. The test covers threshold
equality, missing keys, both containers and overflow. The location is
retained with a comparison-only black box in the sum. The heartbeat
comparison reuses the earlier logic unit and its ABI stubs with whitespace
adjusted to the measured source position. All 365 and 185 caller bytes
match after relocation. The local sum, time-query, notification and
collection callees remain outside those comparisons.

## Replay

Run from the repository root with Linux x86-64, Python 3.14.10,
Capstone 5.0.7, Cargo and rustc 1.95.0, LLVM 22.1.2, a C compiler and
make. The offline Cargo cache must contain the allocator packages and
build dependencies in Cargo.lock. The script builds the locked
tikv-jemallocator 0.6.0 dependency and compiles independent ownership
views. It never loads the resulting comparison library.

```bash
F=research/work-items/RE-008-node115-consensus-writer-depth
D=research/work-items/RE-008-node115-consensus-signing-bindings
(cd "$F" && sha256sum --quiet -c MANIFEST.sha256)
python3 -B "$D/references.py"
python3 -B "$F/locations.py"
python3 -B research/work-items/RE-008-node115-consensus-referenced-helpers/verify_data.py
python3 -B "$F/replay.py"
python3 -B "$F/timeout.py"
python3 -B "$F/replay.py" --cargo-target work/re008-depth/clean-deps
for pkg in node115-certificate-caller node115-consensus; do
  for mode in dev release; do
    CARGO_TARGET_DIR="$PWD/work/re008-next/consensus-target" \
      cargo +1.95.0 test --locked --offline --profile "$mode" --manifest-path "src/$pkg/Cargo.toml"
  done
done
CARGO_BUILD_JOBS=2 cargo +1.95.0 check --offline --locked --manifest-path src/hl-node/Cargo.toml
make verify test catalogue-check
make reproduce
```

[Replay source](replay.py) records the exact compiler options and pins
the original writer, the projection and the helper inventory. It resolves
each writer through its typed wrapper relocation. The queue experiment
uses the compiler's layout randomization option with seed 10 and
compile-time assertions for every relevant offset. It disables mutable
noalias for the borrowed queue comparison. Access to these experimental
flags is scoped to the comparison crate's rustc invocation via
`RUSTC_BOOTSTRAP=cs_bincode_enc`. Production crates use the stable defaults.
The test binaries link directly to the comparison rlibs. The cleanup
comparisons use PIC, a local ThinLTO tree build and two units from a
16-unit ThinLTO link. These different compiler profiles are explicit
experiments. There is no claim that #115 used those flags.

The verifier checks every outgoing field against its role, source
relocation and target instruction bytes. It rejects a flipped opcode,
a wrong displacement inside each mask, and changed relative targets for
the vtable and GOT slots. Callee hashes and local extents are recorded
even when the local callee differs from the target specialization.
For example, the borrowed word writer has 120 local and 119 target
bytes. Allocator and B-tree helper identity remain separate questions.
The next compiler comparison should determine what causes recovery
address formation to precede both copies while retaining the observed
tuple error exits. The four earlier map and set mismatches remain open.
