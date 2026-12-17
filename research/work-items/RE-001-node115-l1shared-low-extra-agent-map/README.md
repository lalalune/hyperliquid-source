# RE-001 #3914 · ExtraAgent MessagePack struct-map serializer

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `8dbdad3d12`. The l1-shared comparison covers one complete 771-byte
FDE at linked VA 0x3be94c0..0x3be97c3. The captured ELF is read only.

## Observation and source inference

Calls at 0x415c73e, 0x415c8fe, 0x415c998, 0x415c9cd and 0x415cbcd
all resolve to this entry. The serializer flag is at +0x1b. It chooses
between map and array headers. The count equals one plus the nonempty
name predicate (length at +0x10) and the present time predicate (nonzero
word at +0x18). The map keys are single-byte strings in n, v, a order.
The address starts at +0x24 and becomes 42 lowercase hex characters
including 0x. See the [borrowed writer](../RE-010-node115-agent-serialize-borrowed-identity/README.md)
for the +0xb serializer layout and an earlier negative result on this FDE.

The probe adapts the repository's MIT [MainAgent harness](../RE-010-node115-main-agent-serialize-identity/harness)
and the borrowed writer's inferred ExtraAgent fields. It derives Serialize
with omission of empty String and absent Option. The Time implementation
passes its NaiveDateTime through a non-inlined generic function that invokes
the real Serde newtype method. A second call with a runtime name keeps the
name argument live. This recreates the out-of-line newtype call. The other
writer instances anchor generic code generation. These are harness choices,
without a claim about production source spelling or crate boundaries.

The derived Time experiment in a two-CGU library produced 767 bytes and
called collect_str directly. With the newtype helper in a library the call
used a six-byte GOT form and gave 772 bytes. Compiling the serializer and
helper in the binary crate with 16 CGUs gives the direct call and 771 bytes.
The verifier selects exactly one ExtraAgent symbol of that extent and
uses its linked bytes unchanged.

## Comparison

Both independent offline builds agree on the entire .text section and all
extracted fields. 719 of 719 non-relocation bytes match. The exclusions
are 13 four-byte displacements from .rela.text with addend -4. The stripped
target's reference forms are checked against instruction opcodes and
resolved destinations. Raw bodies and differences are in records.json.

| Fields | Kind | Target and checks |
| --- | --- | --- |
| 73, 118 | PLT32 | Map at 0x3d4f9a0 and array at 0x3d50540, distinguished by MessagePack markers |
| 207, 441 | PLT32 | String writer at 0x41c6610, fixstr and str32 markers |
| 290 | PC32 | Four literal bytes Time at 0x459f78 |
| 308 | PLT32 | Newtype serializer at 0x419a5c0, _ExtStruct test and expected tuple error |
| 430 | GOTPCREL | Slot 0x64e4d08 to 0x2eabb50 via RELATIVE, 0x prefix and lowercase alphabet |
| 536, 585, 627, 666, 706, 751 | PLT32 | Shared Vec reserve at 0x43bd910, growth thresholds |

Compiled references must resolve to the relocation symbol or its GOT
entry. The newtype extension test uses immediate fragments in the target
and memory loads in the probe. Helper roles and literals are checked on
both sides. Full helper bytes, their internal references, unwind equivalence
and whole-component identity remain open. No gate change. Next compare
the two agent JSON serializer FDEs.

## Reproduction from the repository root

```sh
p=research/work-items/RE-001-node115-l1shared-low-extra-agent-map
python3 -B "$p/verify.py"
python3 -B -m unittest discover -s tests -p test_l1shared_low_extra_agent_map_115.py -v
CARGO_HOME="$(mktemp -d)" CARGO_TARGET_DIR="$PWD/work/extra-tests" cargo +1.95.0 test --offline --locked --manifest-path "$p/harness/Cargo.toml"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The verifier uses the nonce sweep packet's static ELF reader and fresh
Cargo homes under work/. The harness uses edition 2021, optimization level
3, ThinLTO, overflow checks and vendored tikv-jemallocator 0.6.0. Use
`--write` to regenerate the linked Rust body and record. The verifier
rejects 1,542 one-bit mutations across both bodies and 13 incorrect
relocation kinds. The Python tests additionally swap the map and array
writers and corrupt the time name, hex digits and extension error. The
Rust test checks exact encoded bytes for four combinations of omitted
fields, a leap-day timestamp and an address with leading zeros.
