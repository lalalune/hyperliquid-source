# RE-007 #3920 · Empty book construction and cold TLS initialization

Component `dex-registry`, Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Initial checkout `c46f43fc0e5afb0a7209083e0039c82aabd73194`. The shared checkout
advanced to `ad09a43daae7968257e53642b9a83bf38569deaf` for validation.
The probe inputs and relevant prior comparisons were unchanged. Local
`origin/main` checked through `9c8238245076173cb64643b9d5e19dc931df79d1`.
Offline only. No hosted PR count, submission, registry edit or gate request.

Can Rust reproduce the complete constructor that the PerpDex append calls,
including cold and cleanup code? The [previous comparison](../RE-007-node115-m-dex-registry-a/)
had 476 bytes against 477 at `0x38cca40`. The
[function inventory](../RE-007-node115-dex-registry-function-inventory/)
listed `0x23e6390` as an open copy. A shard-at-a-time check found the
extent mismatch and no entry starting at the second VA. Both reported setter
leads (`0x54cf1b0`, `0x2bf2a60`) already qualify on replay of the current
`fp-dex-registry.json` records. No credit here for those.

## Evidence

Change types: non-ui

Proof of change: [book.rs](book.rs) emits one complete 477-byte STT_FUNC
[book.bin](book.bin) matching **both** complete .text FDEs after the
specified relocations. Two normalized-only, zero raw-equal and zero unmatched
out of two constructors. Raw 875/954 bytes, 868/868 outside fields.
The existing extent-mismatch candidate remains untouched.

Test results: Two clean builds agree on both measured symbols, RELAs,
constructor exception table and cleanup sizes. A third build using
`Default::default()` for the entire side array retains 477 bytes but changes
the initial store order and fails at 46 non-field bytes per constructor.
One bit flipped at every source and target byte in each of the four
comparisons gave 2,240 rejections. Redirecting either cold call to the
other valid initializer passes a mask-only check and fails destination
validation in both cases.

Runtime logs: [validation.log](validation.log) and [records.json](records.json)
retain the offline results, hex, raw difference offsets, complete selected
FDEs, xrefs, object relocations, symbol bases and control output.
No node, linked probe, network or chain execution. Repository-wide make
checks belong to the coordinator.

| ELF VA range, exclusive end | Caller → call site | Raw | Outside fields |
|---|---|---:|---:|
| 0x38cca40..0x38ccc1d | 0x3f10940 → 0x3f10952 | 437/477 | 434/434 |
| 0x23e6390..0x23e656d | 0x2c53850 → 0x2c53c01 | 438/477 | 434/434 |
| 0x3f11000..0x3f11053 | 0x38cca40 → 0x38ccbf0 | 79/83 | 79/79 |
| 0x26a0430..0x26a0483 | 0x23e6390 → 0x23e6540 | 79/83 | 79/79 |

The two 83-byte helpers already have dependency comparisons. Here each
constructor's PLT32 symbol resolves to the same build's
`Storage::get_or_init_slow` body, with its single PLT32 at +59 calling
`0x5c9fdb0` (Linux getrandom). No additional dependency credit.

## Implementation and comparison

Both callers construct on the stack, scale the append index by 9 then
32, and copy 288 bytes through memcpy slot `0x64df508`. Both store RSI
at +272 and RDX at +264 and zero +280. The second caller tests R12 for
zero before passing it in RDX. The `NonZeroU64` price, asset name, collection
payloads and hashers are layout inferences. The index with unit hasher
models empty storage only. The probe adapts the MIT
[Half](../RE-001-core-adapters-38ed080/drop.rs) and
[book field projections](../RE-008-alt-state-type-decoders/harness/state/l/src/book.rs)
with the repository L1Map and allocator ABI. No Cargo graph is inferred.

All offsets below are decimal from each symbol start. The ten four-byte
RELA fields are unfilled. PC32 at +98, +110, +272 and +283 reads the two
halves of a 32-byte empty table at `0x646f048` or `0x642edb0`. Its RELATIVE
pointer reaches 16 FF bytes at `0x450150`, matching the object constant.
GOTTPOFF +122 also accounts for the three-byte register-preserving
`4c 8b 25` to `49 c7 c4` rewrite at +119. R12 holds -1104. The fast
path copies 16 TLS bytes to +112 and increments the low TLS word.
PLT32 +433, +451, +459 and +467 select TLS initialization, index cleanup,
side cleanup and the unwind PLT stub. GOTPCREL +473 resolves through
`0x64df4c0` to `0x1680cab`. The verifier checks observed destinations
separately from the byte metric. Placement is not independently predicted.
The 28-byte object exception table matches `0x2d04f8` and `0x218ca8` raw.

## Reproduce

From repository root with fresh scratch names, Linux x86-64, Bash,
Rust 1.95.0 (59807616e), Python 3.14.10 and Capstone 5.0.7. [build.sh](build.sh)
runs one compiler at a time, using vendored equivalent 1.0.3, hashbrown
0.15.2 and indexmap 2.7.1. The probe uses edition 2024, -O, overflow checks,
ThinLTO, eight codegen units and saved objects with linking disabled.
The first scratch name `b` was already occupied during exploration, so the
second clean build used `cleanB`. Use fresh names on subsequent runs.

~~~sh
set -e
P=research/work-items/RE-007-node115-i3920-pair-a
sha256sum artifacts/node/115/hl-node
(cd "$P" && sha256sum -c MANIFEST.sha256)
bash "$P/build.sh" replay1
bash "$P/build.sh" replay2
bash "$P/build.sh" replay3 control
python3 -B "$P/verify.py" replay1 replay2 replay3
~~~

The original record generation used `python3 -B "$P/verify.py" --save a cleanB control`.
Default replay requires equality with the saved outputs.

## Results and limitations

The cleanup edges are bound, but the generated drop bodies differ in
extent. The 154-byte index drop reaches 180-byte targets `0x38eea60`
and `0x242cc40`. The 254-byte array drop corresponds to 78 bytes at
`0x38ed080` and 428 at `0x242d670`. No aligned cleanup comparison,
whole caller, full unwind, owner uniqueness, component identity or
behavior claim. Next isolate the side-drop inlining decisions against
the out-of-line PerpDex Half drop at `0x38f0490`.
