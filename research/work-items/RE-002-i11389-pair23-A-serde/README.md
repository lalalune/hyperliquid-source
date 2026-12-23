# RE-002 #11389 · Fee schedule and Action Serde replacements

Component allocation is foundation, dependency `vendored-crates`. Consumers
include fees and action-wire. Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference `979e2fa219541d989738686f494d3d5c00d0d557`. MIT probes.
Which of the six Serde-related partial rows can be replaced, preserving
the old evidence and checking the complete extent and direct destinations?

## Results

Two replacements qualify after actual ELF relocations. Both are existing
intervals. They add zero denominator bytes. The table records the previous
raw count and differences outside fields, then the two fresh build results.
ELF VAs use exclusive ends. The approved registry remains unchanged.

| Interval | Old raw | Old fixed differences | New raw | New fixed | New placed |
| --- | ---: | ---: | ---: | ---: | ---: |
| 0x1d73fc0..0x1d740fb | 211/315 | 72 | 284/315 | 279/279 | 315/315 |
| 0x3b6a760..0x3b6a7d8 | 96/120 | 5 | 101/120 | 100/100 | 120/120 |

For review, replace `node115-i3929-hse2-1d73fc0` and
`node115-i3929-hse3-3b6a760` in place. Records 0 and 1 of
[comparison.json](comparison.json) contain source offsets in
[bodies.bin](bodies.bin), SHA-256 values, relocation records, destination
lists and per-byte differences. The old six compiled candidates stay in
their cited archives, with hashes, offsets and negative results retained
in `prior_candidates`. The two new bodies give 385/435 raw equal bytes,
379/379 fixed bytes and 435/435 after S+A-P. Neither is raw identical.
Each field is four bytes with addend −4. No other masks or byte edits.
These cases extend existing helper analyses with separately replayable
replacement comparisons against the partial registry rows.

## Evidence

* At 0x28d12e1 the caller in 0x28cd7a0 calls 0x1d73fc0. The previous
  same-length candidate used a 0x4a0 frame, a one-byte 0x80 initialization
  and a 0x438-byte copy. The target has a 0x130 frame, the 16-bit 0x8000
  initializer at +0x48 and a 200-byte copy. Raw bytes for the wrapper,
  reader and drop agree with the earlier [fee copy](../RE-004-fees-schedule-copy/)
  compiler hashes. The [vote fee probe](../RE-005-i3912-vote-fee-json/)
  and family B `misc::NewFeeSchedule` supply the eight-field model.
  This compilation uses the existing jemalloc ABI shim. At wrapper
  operands +74, +202, +223/+270 the actual compiler symbols bind to
  deserialize_struct 0x1e41c80, peek_error 0x1d75420 and the typed
  destructor 0x1daf420. All three of these source bodies agree outside
  their own fields, including 7,605/7,605 fixed bytes of the 8,213-byte
  reader. +102 calls memcpy via 0x64df508. +245/+303 reference 0x64df4a0,
  +278 references 0x64df4c0 and +311 reaches the unwind PLT 0x63f0a50.
  The dynamic slots are checked separately from the function bytes.
* The [Action input analysis](../RE-005-i3912-rmp-action-input/) identified
  a byte fallback. Here the byte load at 0x2f988da is followed by a call
  at 0x2f988e3 to 0x36bd1f0. This reader loads `type` and
  `internally tagged enum Action` and calls 0x3b6a760 at 0x36bd243.
  The old visitor sign-extends DL, emits tag 2 and takes the visitor in
  RSI. The target zero-extends SIL, emits tag 1 and takes the visitor in
  RDX. The new probe passes the actual tagged-content visitor to
  Serde's invalid_type with Unexpected::Unsigned. A u8 tag projects the
  success layout, which this rejection path never constructs. The fresh
  signed control holds the ABI constant and still differs at +8,+10,+21.
  On the host, both signed and unsigned projections were tested for all
  256 byte values against the unsigned Deserializer path. All unsigned
  messages agree. The signed messages diverge for 128..255.
* Action binding +34 names the Expected vtable at 0x6472b48. Both compiler
  and target tables have zero drop, size 32, alignment 8 and one method
  at +24. Its 24-byte method at 0x3b5f020 agrees directly. +56 reaches
  Unexpected::fmt via 0x64dfed0 to 0x5c4f380, +78 reaches 0x452a050,
  +90 points at the complete 30-byte descriptor at 0x44f07a and +100
  calls 0x3046740. The latter Error::custom is **157 vs 154 bytes** in
  the fresh build, retained as an unequal extent. Independently, the
  [shared archive](../RE-002-node115-rmp-shared-link/) compiler body
  originally placed at 0x4892290 has the required 154 bytes. Replay
  verifies its original linked hash, recovers its compiler-zero RELA
  fields and verifies the unlinked hash before placing its four GOT
  references at 0x3046740. All 154 bytes agree there. This is separate
  helper evidence, with zero new credit.

## Remaining four partials

* 0x298d2f0..0x298d9a7 and 0x298e150..0x298e7fe have four fixed
  differences each. Their shared indirect call through 0x64e1e48
  resolves to 0x167a9c0, taking widths 20 and 32 in R8D. Direct callers
  include 0x1f653ad and 0x1f4cd4b. The registered Alloy FixedBytes
  reader candidates store EAX then ECX, while the target stores ECX
  then EAX. The two four-byte loads start three bytes apart, as do
  the stores. For the first reader the shared source byte at RSP+35
  becomes RSP+59 in both orders. For the second, RSP+11 becomes RSP+51.
  These observations cover the overlap only. Both remain byte mismatches.
* 0x58ca280..0x58ca5ba and 0x58cd140..0x58cd47a each differ at nine
  fixed bytes. The respective edges at 0x48c1317 and 0x48c9a17 reach
  readers calling 0x4c00430 and 0x4bec580 at operand +266. The stride is
  104. Both call 0x5b0d830 at operands +638 and +749. At +612 the
  target advances the element pointer by eight before cleanup. The
  existing [HHQ probe](../RE-001-node115-alt-hhq-vec-visitors-58ca280/)
  calls the tuple destructor with the base pointer instead. The inlining
  decision and hash type assignments remain unresolved.

## Reproduce

From repository root on macOS arm64 with Python 3.12.14, pyelftools
0.33, Capstone 5.0.7, Rust/Cargo 1.95.0 (59807616e, LLVM 22.1.2)
and installed x86_64-unknown-linux-gnu standard library. Only the
independent unsigned probe runs on the host. No captured execution,
keys, network or external services.

```sh
set -eu
p=research/work-items/RE-002-i11389-pair23-A-serde
d=work/serde-pair23-replay
mkdir -p "$d"
bash "$p/check-host.sh" "$d/host"
for i in a b; do bash "$p/build.sh" "$d/$i" "$d/target"; done
python3 -B "$p/replay.py" "$d/a" "$d/b"
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

The two fresh post-LTO output directories reuse the locked family B
Cargo dependency build. The script compiles serde_json 1.0.152 with
std, raw_value, unbounded_depth, 64-bit fast arithmetic and memchr 2.8.2
for the wrapper, separately from family B's locked 1.0.154. The visitor
uses serde and serde_core 1.0.229 and rmp-serde 1.3.0 with rmp 0.8.14.
The host-only check uses the existing locked visitor probe with rmp
0.8.15. Serde and serde_json are MIT OR Apache-2.0, rmp-serde is MIT.
No vendor source is copied. Build flags include opt-level 3, checked
overflow, ThinLTO, 6 and 16 units respectively and saved temps. The
linker is disabled for the cross builds. The script reads complete
post-LTO STT_FUNC sections and the actual signed PC-relative .eh_frame
records in #115. Use --record as the final replay argument only to
regenerate the comparison archive. [Offline output](offline.log)
includes corruptions of every candidate byte, field metadata, destinations,
extents and field counts. The early single-descriptor visitor compiled
to 113 bytes. Multiple Error::custom format uses preserved the descriptor
argument. An initial unsupported LLVM threads option was removed.

This is a bounded compiler experiment. It leaves the original dependency
graph, allocator, recursive callees, exception tables, higher-level behavior
and executable identity open. No change to progress, registry or catalogue
is requested before review. The next comparison should target the two
104-byte tuple drop loops while preserving the existing mismatches.
