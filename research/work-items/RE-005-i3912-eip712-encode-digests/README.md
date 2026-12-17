# RE-005-i3912-eip712-encode-digests

Issue 3912, component action-wire, target node 115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

## Result

Node 115 has one encode_eip712 instance per EIP-712 user-signed action. Each GOT-calls exactly one of the 40
struct hashes matched by the RE-005-i3912-eip712-struct-hash packets. All 40 match their exact FDE extents,
relocation-qualified, in an independent rustc 1.95.0 ThinLTO rebuild: 34,984 B, 31624/31624 non-relocation
bytes, 840 relocations bound.

- 20 FDEs of 870 B were already registered as node115-upper-twin windows by RE-001-node115-upper-twins. They are
  compared here but not credited again.
- 20 FDEs are newly registered: 16 of 875 B, 2 of 881 B and 2 of 911 B, 17,584 B in total.

Each rebuilt instance is bound to its node FDE through the struct-hash GOT call. The rebuilt relocation names the
struct_hash of the same type builder, and the node GOT slot resolves to that struct hash.

## Semantic check

The driver prints the encode_eip712 digest of one value per action. verify.py recomputes each one in Python:
keccak256 of 0x1901, the EIP712Domain separator (name HyperliquidSignTransaction, version 1, chainId 42161,
verifyingContract zero) and the struct hash. All 40 digests match in both builds.

## Source

There is no new Rust. The function is the default ethers_core Eip712::encode_eip712 method. The domain() of each
typed.rs struct inlines into it: it builds an EIP712Domain with name, version, chainId and verifyingContract, calls
separator() through the GOT, and drops the two strings. It then GOT-calls struct_hash, concatenates three slices
and runs keccak256. typed.rs is the RE-005-i3912-eip712-struct-hash-bytes copy, used unchanged. The driver is the
struct-hash-fields driver with one added encode_eip712 call and print per action.

## Unknowns and controls

The bytes depend on the composition of the driver crate, where encode_eip712 is instantiated. Control
driver-hex-print prints the digests as hex strings instead of Debug arrays. Every instance then grows by 12 B and
none match. In that build the slice-concat callee is a specialised copy without the count argument, and the
digest is spilled before the free. Which code shared these instances in node 115 is unknown, so this packet
reproduces compiler state. It does not recover the original driver.

## Reproduce

    bash research/work-items/RE-005-i3912-eip712-encode-digests/build.sh work/i3912/eip712-encode-digests-build
    python3 research/work-items/RE-005-i3912-eip712-encode-digests/verify.py --generate work/i3912/eip712-encode-digests-build --self-test
    python3 research/work-items/RE-005-i3912-eip712-encode-digests/controls.py

offline.log holds these commands with their output.
