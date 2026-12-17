# RE-005-i3912-tagged-arm-force-increase-epoch

Issue 3912, component action-wire, target node 115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

## Result

The ForceIncreaseEpochAction arm serializer at 0x421c3c0..0x421c5a5, 485 B, matches its exact node 115 FDE extent,
relocation-qualified, in an independent rustc 1.95.0 ThinLTO rebuild: 429/429 non-relocation bytes, 14
relocations. The window is newly registered. Its only direct caller is Action::serialize 0x36b1600 (call at
0x36b280c). The caller passes the variant name ForceIncreaseEpoch (18 B) and the tag ForceIncreaseEpochAction
(24 B). The arm .rodata relocations bind to the keys validatorsAndSignatures, newActiveEpoch and nonce.

## Observations

The arm writes a map of length 4: the type entry, key validatorsAndSignatures, key newActiveEpoch with the u64 at
+0x20 and key nonce with the u64 at +0x28. Both u64 values go through the rmp integer writer 0x3d517e0 and are
loaded after their key writes. The first field sits at +0 and is 32 bytes. The arm passes it to 0x419e700, an
rmp serialize_newtype_struct instance called with the name UnvalidatedCollection (21 B). 0x419e700 then calls
0x4153060. Neither callee is reproduced or registered here.

## Source and controls

driver.rs is the RE-005-i3912-tagged-arm-hip3-liquidator-transfer driver with this arm added in arms:

    pub struct UnvalidatedCollection<T>(pub T);
    pub struct Epoch(pub u64);
    pub struct Nonce(pub u64);
    #[serde(rename_all = "camelCase")]
    pub struct ForceIncreaseEpochAction {
        pub validators_and_signatures:
            UnvalidatedCollection<HashMap<H256, String, BuildHasherDefault<DefaultHasher>>>,
        pub new_active_epoch: Epoch,
        pub nonce: Nonce,
    }

All of these derive Serialize. The collection element type is a stand-in. It is chosen only because a HashMap
with a zero-sized hasher is 32 bytes, which puts the two u64 fields at the node offsets. The
src/node115-alt-trading-action-serialize crate models this field as UnvalidatedCollection<L1Map<Hash, Signature>>.
This packet makes no claim about the element types or the map wire form.

controls.py rebuilds two other spellings, and neither is relocation-qualified:

- collection-btreemap: a 24-byte BTreeMap stand-in. It is 485 B, but the u64 loads use offsets +0x18 and +0x20.
- epoch-nonce-bare-u64: newActiveEpoch and nonce as plain u64. It is 516 B.

In this driver the hip3LiquidatorTransfer arm 0x46d7bb0 and the SystemUsdClassTransfer arm 0x44cccf0 rebuild at
624 B and 555 B. The extra HashMap code changes their codegen. Both stay registered from their own packets. The
validatorL1Status arm 0x3c21d70 still matches.

## Reproduce

Use a fresh CARGO_TARGET_DIR. The build script requires exactly one rlib per dependency.

    export CARGO_TARGET_DIR=$PWD/work/i3912/target-force-epoch
    bash research/work-items/RE-005-i3912-tagged-arm-force-increase-epoch/build.sh work/i3912/tagged-arm-force-increase-epoch-build
    python3 -B research/work-items/RE-005-i3912-tagged-arm-force-increase-epoch/verify.py --generate work/i3912/tagged-arm-force-increase-epoch-build --self-test
    python3 -B research/work-items/RE-005-i3912-tagged-arm-force-increase-epoch/controls.py

offline.log holds these commands with their output.
