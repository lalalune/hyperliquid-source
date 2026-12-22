# RE-008 #3928 · Staking Expected vtables on Linux x86-64 node #115

Can a linked Rust visitor family reproduce the complete data objects
referenced by staking deserializers, including each relocated formatting
method and its pointed-to string?

Base fb70a31a1abb64d7b659372828a5ff54f225d06f.
Static artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
All addresses are ELF VAs before load bias.

## Selection and novelty

The local [staking cleanup record](../RE-010-node115-staking-conversion-cleanup/)
links [lalalune #3928](https://github.com/lalalune/hyperliquid-source/issues/3928).
The catalogue still scores staking 3/4. The technical gap is valid.
No hosting metadata was queried. The seed catalogue has no candidates.
[Alt-chain diagnostics](../RE-008-alt-chain-diagnostics/) already compared
the 96 staking formatting bodies selected by the replay from fp-staking.
[Map ownership](../RE-001-i11362-w09-staking-map-owner/) used the CStaking
reference at 0x1e9243a. The new result covers all 168 distinct tables
with RELATIVE slots to those methods. Recording tested half-open interval
overlap against the root data registry and every data shard and found none.
Only the 5,376 data bytes are proposed in candidates.json. No code or
literal credit, registry edits or gate changes.

## Reproduce from root

Use the existing #115 FDE index and cached locked crates. Python 3.12.3,
Capstone 5.0.7, pyelftools 0.32, cargo 1.95.0 f2d3ce0bd and rustc 1.95.0
59807616e. New work MIT. Cargo.lock uses the project orderbook Expected
probe's dependency pins including yanked serde_core 1.0.229 (MIT OR
Apache-2.0). Only the local package name changed. No network or execution
of either compared ELF.

    p=research/work-items/RE-008-node115-m-staking-b
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    python3 "$p/replay.py" | diff -u "$p/offline.log" -

Replay internally runs the following build and compares all three
artifacts byte for byte. Initial recording used python3 "$p/replay.py"
--record before registration. Normal replay leaves the packet unchanged.

    cargo +1.95.0 build --offline --locked -j2 --release --manifest-path "$p/Cargo.toml" --target-dir work/staking-b

Initial make doctor completed. make verify passed binary and import checks
then stopped at the preexisting tools/elf_index.py digest mismatch.

## Observations and limits

The probe coerces 31 distinct unit visitors to dyn Expected. The linked
ELF supplies each 32-byte table in tables.bin, repeated in candidate order.
Both ELFs have null drop, size zero, alignment one and a zero file word
with exactly one R_X86_64_RELATIVE at +24. That identical raw layout
alone cannot distinguish any pair. Each records.json entry gives one
RIP-relative LEA witness [FDE start, instruction] decoded linearly from
the indexed start, both method bodies and the exact counted UTF-8 text.
For CStaking the reference selects 0x6424dd0, whose slot at 0x6424de8
points at 0x2c7d5b0..0x2c7d5c9 loading 15 bytes at 0x7b9e50.

The method comparison uses the linked symbol size and target FDE end,
checks the registered target hash and places only the rebuilt LEA disp32
at +14 using the independently decoded target literal VA and method VA.
All 25 bytes then agree with no mask. This tests placement consistency.
Target addends come from ELF, so absolute addresses are observations,
not independently predicted. The adjacent tests first enforce the chosen
slot and then allow the wrong slot through to test the actual pointee.
Equal-length tests redirect the LEA to another real literal. Other tests
perturb alignment, method opcode and text. See offline.log for counts.

Visitor roles are inferred from project labels and matching text.
Duplicate implementations with identical semantics remain indistinguishable
from their bodies alone. LEAs show references, without proving reachability.
No exhaustive claim about other traits, other reader paths, runtime
dispatch, validator transitions or whole-module identity.
