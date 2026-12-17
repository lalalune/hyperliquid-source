# RE-005-i3912-tagged-arm-vault-transfer

Issue 3912, component action-wire, target node 115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

## Result

The vaultTransfer arm serializer at 0x44c3970..0x44c3c1a, 682 B, matches its exact node 115 FDE extent,
relocation-qualified, in an independent rustc 1.95.0 ThinLTO rebuild: 618/618 non-relocation bytes, 16
relocations. The window is newly registered. Its only direct caller is Action::serialize 0x36b1600 (call at
0x36b21c6). The caller passes the variant name VaultTransfer and the tag vaultTransfer (13 B each).
The arm .rodata relocations bind to the keys vaultAddress, isDeposit and usd.

The same build still matches the subAccountTransfer arm 0x46d5940, the evmRawTx arm 0x44b0e30, the hip3LiquidatorTransfer arm 0x46d7bb0, the
SystemUsdClassTransfer arm 0x44cccf0 and the validatorL1Status arm 0x3c21d70. All five are already
registered, so only the new 682 B window is credited here.

## Observations

The arm writes a map of length 4: the type entry, key vaultAddress with the 20 bytes at +8 hex-encoded through
the impl-serde GOT call (42-byte buffer), key isDeposit with the bool at +0x1c, and key usd with the u64 at +0
written by 0x3d517e0. The bool marker is pushed onto the output Vec inline, with the grow path through 0x43bd550
and 0x43bd910.

## Source and controls

driver.rs is the RE-005-i3912-tagged-arm-sub-account-transfer driver, which already defines Usd, with this arm
added in arms:

    #[serde(rename_all = "camelCase")]
    pub struct VaultTransferAction { pub vault_address: H160, pub is_deposit: bool, pub usd: Usd }

It derives Serialize. controls.py rebuilds usd-bare-u64, with usd as a plain u64. It is 685 B and not
relocation-qualified. The name Usd is a stand-in and is not in the binary.

## Reproduce

Use a fresh CARGO_TARGET_DIR. The build script requires exactly one rlib per dependency.

    export CARGO_TARGET_DIR=$PWD/work/i3912/target-vault-transfer
    bash research/work-items/RE-005-i3912-tagged-arm-vault-transfer/build.sh work/i3912/tagged-arm-vault-transfer-build
    python3 -B research/work-items/RE-005-i3912-tagged-arm-vault-transfer/verify.py --generate work/i3912/tagged-arm-vault-transfer-build --self-test
    python3 -B research/work-items/RE-005-i3912-tagged-arm-vault-transfer/controls.py

offline.log holds these commands with their output.
