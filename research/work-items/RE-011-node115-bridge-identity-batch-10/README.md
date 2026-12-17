# RE-011 · #3917 · Bridge2 tracker field writers

Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline `ef0b040e7639f345863a3e7af4636e955341c68f`. Which
fields and return semantics are hidden behind the four tracker calls
in each [Bridge2 state serializer](../bridge-state-serializer-115/)?

## Evidence

All addresses are original ELF VAs. Each column gives the field helper
entry reached by the indicated parent. Each helper covers 92 bytes.

| State member | Offset | 0x291e600 | 0x44d2370 | 0x5afb950 |
| --- | ---: | --- | --- | --- |
| withdrawal_signatures | +0x80 | 0x293e660 | 0x44fb690 | 0x5b6b190 |
| withdrawal_finalized_votes | +0xb8 | 0x2940ff0 | 0x44f7b50 | 0x5b68d80 |
| validator_set_signatures | +0xf0 | 0x293e600 | 0x44f78f0 | 0x5b68ec0 |
| validator_set_finalized_votes | +0x128 | 0x293d430 | 0x44f85b0 | 0x5b69340 |

At 0x44d264b the state serializer forms state +0x80 in rdx and calls
0x44fb690 at 0x44d2658. The helper's comparison at 0x44fb69b skips
the key only on zero at writer +11. For any other mode it loads
0x7d0a13, length 21, and calls 0x41c6110. The comparison at 0x44fb6bb
accepts rax = 2. On error the three stores at 0x44fb6db..0x44fb6e6
write 1 << 63, rax and rdx. Success jumps to 0x3683980 with the original
output slot, member and writer. The nonzero test differs from the
parent's equality-to-one check for its inline keys. Mode 2 and 255 are
synthetic branch controls. Their occurrence at runtime is unknown.

[Production code](../../../src/bridge/src/tracker_field.rs) models
the mode, key and error behavior. [Probe](probe.rs) instantiates it
with opaque map and writer storage and separate compile-only adapters.
No layout past the mode byte, concrete error type or map implementation
is inferred. Tests use synthetic writers to check all four names, the
unnamed bypass, both key error tags and an unchanged downstream error.

## Comparison

[Raw records](records.json) check all 12 parent calls, state offsets,
FDEs, literal contents, string calls and tracker jumps. Four independent
Rust symbols each cover three targets. Each has 80/92 raw bytes equal.
The only masks are compiler RELA fields of width four at +20 (PC32
literal), +36 (PLT32 string call) and +61 (PLT32 tracker tail jump),
all with addend −4. All 960 unmasked bytes agree. Each of 60 mutations
and 36 single-field omissions fails qualification. The 12 verified
windows are shared serializer specializations, recorded as dependencies.
No raw placement claim. The jump destinations are observed in the
compared instructions. Their bodies, parent serializers, exception
metadata and the component denominator remain open. No gate change.

## Offline replay

Python 3.12.3, GNU objdump 2.42 and Rust 1.95.0. The verifier builds
the locked bridge library, then compiles a single-unit probe at
opt-level 3 with checked overflow. No captured or probe execution.

```sh
p=research/work-items/RE-011-node115-bridge-identity-batch-10
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x44fb690 --stop-address=0x44fb6ec artifacts/node/115/hl-node
python3 -B "$p/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path src/bridge/Cargo.toml
make reproduce
make catalogue
make verify test catalogue-check
```
