# RE-002 · #3929 · MessagePack address-set field

Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

[Same-extent census 3](../RE-002-i3929-harness-same-extent-wave3/) entry 132
has the two-byte key f5 at offsets 57 and 58. The complete 189-byte
.text FDE at 0x282f450 writes a MessagePack fixstr marker 0xa2 and
stores the two bytes ar. The [typed probe](typed.rs) instantiates
rmp-serde 1.3.0 SerializeStruct::serialize_field with an owned Vec<u8>
serializer, serde 1.0.229 and BTreeSet<primitive_types::H160> from
primitive-types 0.12.2. Its unmodified compiler section matches 173/189
directly and 173/173 outside RELA, up from 171/189. Four zero operands
at +6, +73, +109 and +163 remain unresolved. The first two branches
reach 0x2228ba0. Both reserve calls reach 0x231e050, where the same
build also matches the 142-byte FDE outside RELA (130 raw).

[Comparison data](comparison.json) include all 182 equal-size .text FDEs.
Two additional matches on literals, 0x44f84f0 and 0x5b682a0, use different
sequence and reserve functions. They receive no credit. Rebuilding with
key f5 reproduces the entire original negative body. The verifier flips
every literal, omits each relocation, shifts the comparison one byte in
both directions, and detects changed targets inside the four operands.

## Caller evidence

The [UserStates layout](../RE-008-clearinghouse-user-states-115/) has
six fields within +0x60 through +0x148 of Clearinghouse. The JSON writer
at 0x446b620 adds +0xc8 and calls 0x44f4ad0, which references ar. The
MessagePack writers also pass +0x128 for ar, following open_order_tracker
and preceding oracle. Both pass +0x110 to serialize users_with_positions
with the same sequence function as their ar field.

| Caller | ar operand | Field | Sequence | Write path |
| --- | --- | --- | --- | --- |
| 0x274fba0 | +748 | 0x282f450 | 0x2228ba0 | key in instructions |
| 0x27502f0 | +668 | 0x282f510 | 0x223a820 | key data at 0x5f69bf |

The [Wave 13](../RE-002-node115-rmp-serde-json-monomorph-census/) peer
at 0x282f510 matches the same build at 80/96 and all literals. It also
matches the f5 build on instructions, so the referenced key matters.
The verifier checks the original unlinked
[owned](../RE-001-i3925-vaults-btreeset-collect-seq/) and
[fallible](../RE-010-alt-action-serializers/) 701-byte sequence bodies.
Both have 654 raw matches and zero literal differences. Both call
0x2387b20 for the next entry and use the slot at 0x64e4d08 for
0x2eabb50 with input length 20 and output space 42 on both write paths.

The Rust records project selected fields for compiler context. The
native serialization order and offsets of the nested record are
corroborated. Application type names and exact source definitions remain
inferred. The outer projections differ at 1459/1868 and 1139/1561 bytes.
The new build inlines iterator work in the two sequences at 1204/701
and 1174/701 bytes. Its RMP 0.8.14 string writers differ at 532/650 and
1270/1184 bytes. No peer, caller or helper receives additional credit.

## Version control and replay

RMP 0.8.14 and 0.8.15 produce identical measured field bodies. Only
0.8.14 among these builds reproduces the [Wave 20 helper
objects](../RE-005-node115-wave20-rmp-serde-a-census/) for both array
lengths. At 0x25e7c10, 0.8.14 matches 277/291 and all literals. The
0.8.15 candidate differs at offsets 23, 25 and 26 outside RELA.
At 0x25e7940 the 0.8.14 result matches 687/713 and all literals, while
0.8.15 produces 735 bytes. Other source and build combinations remain
untested.

The included lock was generated offline from a copy of the vault set
harness by selecting RMP 0.8.14. Its original lock supplies 0.8.15.
The linker hook copies compiler objects only. Neither the captured node
nor the probe runs. The upstream crates retain their licenses. See
[offline.log](offline.log) for both builds and controls.

```bash
set -eu
p=research/work-items/RE-002-node115-rmp-address-set-field
v=research/work-items/RE-001-i3925-vaults-btreeset-collect-seq/harness
w=research/work-items/RE-002-node115-rmp-serde-json-monomorph-census/harness
d="$(mktemp -d)"
t=x86_64-unknown-linux-gnu
cp -r "$v" "$d/set14"
cp "$p/rmp14.lock" "$d/set14/Cargo.lock"
for i in 1 2; do
    CARGO_TARGET_DIR="$d/wave$i" RUSTFLAGS="-C save-temps" cargo +1.95.0 build \
        --release --locked --offline --target "$t" --manifest-path "$w/Cargo.toml"
    CARGO_TARGET_DIR="$d/a$i" cargo +1.95.0 build --release --locked --offline --target "$t" \
        -p sets --manifest-path "$d/set14/Cargo.toml"
    CARGO_TARGET_DIR="$d/b$i" cargo +1.95.0 build --release --locked --offline --target "$t" \
        -p sets --manifest-path "$v/Cargo.toml"
    python3 -B "$p/build.py" --wave-release "$d/wave$i/$t/release" --set-release "$d/a$i/$t/release" \
        --set15-release "$d/b$i/$t/release" --out "$d/clean$i"
    python3 -B "$p/rebuild.py" --objects "$d/clean$i"
done
for variant in actual control rmp15; do
    diff -rq "$d/clean1/$variant/objects" "$d/clean2/$variant/objects"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
