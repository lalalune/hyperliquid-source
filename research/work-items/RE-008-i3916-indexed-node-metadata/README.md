# RE-008 #3916 · Indexed artifact record that accepts only NodeMetadata (0x57c3920)

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF virtual addresses. The captured program was never run.

- Component: `node-runtime`. The function was on the risk-p02 part list (#3916) only because of where it sits
  in the address space; its part-list label ("l1/bole Operation RMP visit_str") came from a neighbour.
  [RE-008-alt-state-type-decoders](../RE-008-alt-state-type-decoders/README.md) assigns `IndexedArtifactSerde`
  to `node-runtime`.
- Claim: the complete .eh_frame FDE `0x57c3920..0x57c3a51` (305 B) compares relocation-qualified with a
  hand-written `Deserialize` impl for a record that reads an `IndexedArtifactSerde` from a `serde_json::Value`
  and accepts only `NodeMetadata` content. It is built with Rust 1.95.0 on top of the record types of the RE-008
  artifacts harness. 267/305 bytes are raw equal, and 261/261 are equal outside the eleven relocation fields.
  All eleven destinations are checked in the target. One new window, no raw-equal window, no mismatch.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12, pyelftools 0.33, GNU c++filt and Rust 1.95.0:

```sh
d=research/work-items/RE-008-i3916-indexed-node-metadata
python3 "$d/verify.py"
CARGO_TARGET_DIR=work/inm cargo +1.95.0 test --release --offline --locked --manifest-path "$d/Cargo.toml"
python3 tests/test_indexed_node_metadata_115.py
sha256sum -c "$d/MANIFEST.sha256"
```

`verify.py` builds the packet crate twice from empty Cargo homes, like the RE-008 `build.sh`: target
`x86_64-unknown-linux-gnu`, opt-level 3, overflow checks, ThinLTO with 16 codegen units, v0 symbols, saved
objects, and `-Clinker=true` because the jemalloc allocator shim is not linked. It extracts the one function,
requires the two builds to be identical, compares it with the target and rejects nine corruptions.
`--write` refreshes `body.bin` and `records.json`. [offline.log](offline.log) is the raw output, with the
workspace prefix and cargo patch warnings removed. The Rust tests use the system allocator.

## Source shape

```rust
impl<'de> Deserialize<'de> for IndexedNodeMetadata {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let IndexedArtifactSerde { hyperliquid_index, c } = IndexedArtifactSerde::deserialize(d)?;
        match c {
            IndexedArtifactContentSerde::NodeMetadata(m) => Ok(Self { hyperliquid_index, m }),
            _ => Err(D::Error::custom("invalid content")),
        }
    }
}
```

The shape was chosen by comparison. `#[serde(try_from = "IndexedArtifactSerde")]` with an equivalent
`TryFrom` gives 247 or 249 bytes, and `if let` on `a.c` gives 302 bytes. With the destructuring `let` and
`?`, #115 keeps the content tag and first word in registers and copies only the remaining 0xa0 bytes.
`IndexedArtifactSerde::deserialize` has to stay out of line, which needs a second user of it in the crate.

## Observations

- The only caller is the `E8` call at `0x50d9f55` in FDE `0x50d9c50..0x50da0d2`. That function hashes with
  BLAKE3, decodes the record and then reports `invalid index: {} != {}` when the decoded index differs.
- On rejection, #115 drops the decoded content inline. Only the `NodeArtifact` variant (tag 5) owns heap
  memory: its `L1Map<Address, Address>` frees a ring of 40-byte rows or drops a `BTreeMap`.

| Object offset | Built symbol | node #115 destination |
| ---: | --- | --- |
| 18 | compiler data: `IndexedArtifactSerde` (20 B) | 0x935f75, bytes equal |
| 25 | compiler data: field table (32 B) | 0x64b0998: RELATIVE to `hyperliquid_index` (17) and `c` (1) |
| 49 | `Value::deserialize_struct::<IndexedArtifactSerde::__Visitor>` | FDE 0x4d51ec0 |
| 111 | `memcpy` | GOT 0x64df508, GLOB_DAT memcpy |
| 183 | compiler data: `invalid content` (15 B) | 0x935f9b, bytes equal |
| 193 | `<serde_json::Error as de::Error>::custom::<&str>` | FDE 0x4fb4000 |
| 233 | `<BTreeMap<Address, Address> as Drop>::drop` | FDE 0x5245460 |
| 258 | `_rjem_sdallocx` | GOT 0x64df4a0, RELATIVE to FDE 0x635de30 |
| 287 | `drop_in_place::<IndexedArtifactContentSerde>` | FDE 0x57d7560 |
| 295 | `_Unwind_Resume` | PLT 0x63f0a50 |
| 301 | `core::panicking::panic_in_cleanup` | GOT 0x64df4c0, RELATIVE to FDE 0x1680cab |

## Inferences and limits

- The record name `IndexedNodeMetadata` and its field `m` are stand-ins. The output layout (index at +8,
  `NodeMetadata` at +0x10) is what the body writes, but the real field order and names are not established.
- The content types and their layout come from the RE-008 artifacts harness. This packet depends on that crate
  by path and does not change it.
- Which artifact path calls 0x50d9c50 is not established here.
