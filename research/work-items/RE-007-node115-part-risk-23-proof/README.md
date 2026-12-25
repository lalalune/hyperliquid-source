# RE-007 #3916 | First upward tick after scale-zero in node #115

Linux x86-64 ELF virtual addresses, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base and reference revision `7f21f18d2f99514a8d8d5c84635931ecb883bada`.
Source identity is the containing commit and the input hashes in offline.log.
Independently authored MIT. Risk assignment part-risk-23 covers the scale-zero
interface. The ownership map lists this FDE as an exchange inventory lead.
No ownership, registry or gate changes.

## Question and scope

Does a positive scale result already aligned to the spot tick advance?
The original RE-007-node115-scale-zero-caller prefix stopped before the round
call. New tick.rs calls that prefix, preserves its early outcomes, and extends
through the first tick store, [0x3693e59,0x3693f2b), 210 bytes. lib.rs exposes
the module. Cargo.toml and Cargo.lock connect the real l1-shared price_tick
path dependency. The two new unit tests cover ties, exact alignment, distinct
keys and asset index, fixed membership, decimal limits, full width, and
zero bypassing metadata. probe.rs only drives the actual crate for comparison.

## Observations

* verify.py authenticates the ELF, parses five actual .eh_frame records and
  disassembles from their starts. All direct jumps in the 2,079-byte caller
  land at decoded instruction boundaries inside its FDE. See offline.log for
  the bytes, constants, RELATIVE addends and source object. At 0x2bb3202
  slot 0x64e7808 selects 0x3693bd0. Entry RDX is saved at rsp+16. R8 moves
  via R13 into the scaler's RDX. Scaler RCX and later tick RDI both load
  rsp+144. The scaler indexes token rows by the second key. Its zero exit
  skips this entire sequence.
* At 0x3693e59 slot 0x64e1890 selects 0x63efe40. The positive path adds
  the predecessor of 0.5 then clears fractional bits by exponent. The caller
  clamps and converts using a second signed conversion after subtracting
  2^63. The comparison against 2^64-2048 selects saturation above that
  representable value. CMP/ADC raises zero to one. For positive scaled u64
  times binary64 0.98 the infinity and overflow cases are unreachable.
* At 0x3693ee3 the arguments are the same metadata owner, saved entry RDX
  as asset index and R15 as price. 0x3be2a50 selects a 32-byte asset,
  uses fixed 1000 for membership on field 0, otherwise caps the digit tick
  by quote byte49 minus base byte48 as a decimal exponent. Helper contracts
  follow RE-010-node115-tick-size-identity and RE-002-node115-rounding-source.
  Catalogue windows node115-std-63efe40 and node115-i3914-l1-shared-tick-size-3be2a50
  have respectively 0/113 and 40/807 raw differing bytes, the latter all in
  ten relocation fields. Their target body hashes match the logged FDEs.
* The OR and shift select unsigned DIV ECX when both inputs fit u32 and
  DIV RCX otherwise. Both reach INC at 0x3693f08. CMOVE handles wrap,
  MUL and JO retain all ones on overflow, CMP/ADC impose a lower bound
  of one, and 0x3693f26 stores RSI to rsp+24.

## Interpretation and limits

For valid metadata and standard binary64 rounding this is a strict next
multiple. For example 102041 scales at exponent zero and divisor one to
102041, rounds after multiplication to 100000, then advances to 100010
with tick 10. Fixed membership bypasses the decimal subtraction. Metadata
boundaries denote source stops only. Base and quote are descriptive names.
The probe compares the linked Rust against a static arithmetic model using
ELF constants, fractional truncation after bias, decimal digit counts and
a remainder expression. No captured code runs. The three controls change
decoded spill and increment records and an actual constant input in memory.
No machine code is modified.

No caller window overlaps in the baseline byte catalogue. The new 523-byte
Rust through_tick symbol has eight ELF relocations including prefix, round,
two price_tick references and a division panic guard. Its separate API and
logical collections differ from the inline 210-byte continuation. No masks,
aligned byte claim or registerable full FDE candidate. Native map layout,
panic behavior, the saved-word branch at 0x3693f2b and later output remain
open. Trace the saved word into the next floating computation next.

## Offline replay

Run at repository root with Python 3.12.3, pyelftools 0.32, Capstone 5.0.7
and Linux AMD64 Rust 1.95.0. The verifier builds in temporary work/ directories
with two jobs, runs locked offline debug and release tests, emits the release
object with cargo rustc --lib -- --emit=obj,link and links the vector driver.
Two fresh runs agreed byte for byte. Across 3,276 cases, 1,799 were aligned
and 1,452 used the wide division condition. All eight tests passed per profile.
The full suite and public PR checks belong to integration. Boat reported
a missing Git object on automatic sync. The assigned source and shared tick
file had no base differences against local origin/main 668936e31c52.

```sh
make doctor
make verify
d=research/work-items/RE-007-node115-part-risk-23-proof
s=src/node115-scale-zero-caller
export CARGO_BUILD_JOBS=2 CARGO_TARGET_DIR="$PWD/work/r23/build"
cargo +1.95.0 fmt --manifest-path "$s/Cargo.toml" --check
cargo +1.95.0 clippy --offline --locked --manifest-path "$s/Cargo.toml" --all-targets --no-deps -- -D warnings
python3 "$d/verify.py" > work/r23-replay.log
cmp "$d/offline.log" work/r23-replay.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
```
