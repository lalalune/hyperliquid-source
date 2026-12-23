# RE-008 · p02: BTreeSet<alloy Address> read from a MessagePack byte string

Linux x86-64 hl-node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. MIT. No gate change.
Published-crate code (serde_core 1.0.229 `impl Deserialize for BTreeSet`, alloy-primitives 1.6.1 `Address`):
registered with component `foundation` and `dependency: vendored-crates`, not first-party credit.

## Result

Observation: the two 889-byte FDEs 0x1848140..0x18484b9 and 0x2fd0890..0x2fd0c09 equal
`<BTreeSet<Address> as Deserialize>::deserialize::SeqVisitor::visit_seq::<SeqDeserializer<Copied<slice::Iter<u8>>,
rmp_serde::decode::Error>>` compiled from [harness/src/main.rs](harness/src/main.rs) outside their relocation
fields: 1,778 bytes, 1,714 of them raw-equal. Two new windows in
[dep-vendored-crates-06.json](../../byte-windows/dep-vendored-crates-06.json); neither extent was registered before.
This is the path rmp-serde takes when a set of addresses arrives as a bin string: every byte becomes one element,
and each element fails through the default `Visitor::visit_u8`.

How the element type was identified (observation, [census.py](census.py) `element_check`): each function calls an
out-of-line `Visitor::visit_u8` (0x2649540 and 0x3d3cc80). Its invalid_type error uses a visitor vtable whose
`expecting` entry (0x26a1c40, 0x3d52860) formats the alloy-primitives FixedBytes text
" bytes, represented as a hex string of length " (0x43ba17). The BTree node holds 20-byte keys (stride 0x14), compared
by memcmp of 20 bytes through the memcmp GOT slot.

How the crate version was narrowed (observation): alloy-primitives 1.7.3 replaces the derived `Ord` of FixedBytes
with an unrolled big-endian compare. With 1.7.3 the same harness gives a 969-byte visit_seq with no memcmp call; with
1.6.1 (derived `Ord`) it gives the 889 bytes of #115. #115 has 4,083 memcmp(_, _, 20) call sites in .text
(`census.py --memcmp20`), consistent with a derived-Ord FixedBytes<20> throughout. This does not pin the release:
any alloy-primitives before the unrolled compare may give the same body; 1.6.1 is the one built here.

Callers (observation): 0x1848140 is called from the registered `any_inner` 0x19053f0, 0x2fd0890 from 0x307b170
(both node115-rmp-opaq-w16). Those are reached from next_element::<BTreeSet<..>> readers registered as
node115-alt-decode4-18bc8e0 and -3046150 (RE-011-alt-evm-decoders, `EpochTracker<BTreeSet<Address>>`).
Inference, not checked: the owning field is a validator or signer set of the staking state.

Not covered: 0x1847cb0 (564 B), the same visit_seq for `BTreeSet<AssetWire>` (its visit_u8 visitor expects
"tuple struct AssetWire"); the element check rejects it.

## Harness

[harness/src/main.rs](harness/src/main.rs): a never-inlined reader that decodes T with `rmp_serde::from_slice` and
with a borrowed-slice `rmp_serde::Deserializer`, for `BTreeSet<Address>`, `Option<BTreeSet<Address>>`,
`Vec<Address>` and `Address`. Release profile, opt-level 3, overflow checks, thin LTO, 16 codegen units,
tikv-jemallocator 0.6.0, rustc 1.95.0, v0 mangling. serde, serde_core, serde_derive, rmp and rmp-serde come from the
repository vendor copies ([harness/Cargo.toml](harness/Cargo.toml)); alloy-primitives 1.6.1 from crates.io (lock).

## Reproduce

From the repository root, on Linux x86-64 with rustc 1.95.0 and the crates in the lock:

```
d=research/work-items/RE-008-node115-p02-address-set
(cd $d && sha256sum -c MANIFEST.sha256)
CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=NEW_DIR RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" cargo +1.95.0 build --release --locked --manifest-path $d/harness/Cargo.toml
python3 $d/census.py --verify --rebuild NEW_DIR/release/deps
python3 $d/fncmp.py NEW_DIR/release/deps BTreeSet 0x1848140:889 0x2fd0890:889 0x1847cb0:564
python3 $d/census.py --memcmp20
```

`census.py --verify` without `--rebuild` needs no build. Commands and outputs, including the negative controls
(alloy-primitives 1.7.3 build; element check on 0x1847cb0): [offline.log](offline.log).
Test: [tests/test_p02_address_set_115.py](../../../tests/test_p02_address_set_115.py).
