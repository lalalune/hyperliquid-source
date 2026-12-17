# RE-005-i3912-eip712-struct-hash-bytes

Issue 3912, component action-wire, target node 115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

## Result

The two SendToEvmWithData EIP-712 struct hashes left unmatched by RE-005-i3912-eip712-struct-hash-fields now match
their exact node 115 FDE extents, relocation-qualified, in an independent rustc 1.95.0 ThinLTO rebuild:
2 FDEs, 5,710 B, 5110/5110 non-relocation bytes, 150 relocations bound. Both windows are newly registered.

| Node 115 FDE | Bytes | Type builder | Struct |
| --- | --- | --- | --- |
| 0x4428520 | 2964 | 0x44290c0 | SendToEvmWithData with payloadMultiSigUser and outerSigner |
| 0x44396b0 | 2746 | 0x443a170 | SendToEvmWithData |

With this change all 40 struct hashes in the shared build are relocation-qualified, and both builds print 40/40
struct hashes equal to an independent Python EIP-712 encodeData hash.

## Observation

At the data field node 115 calls the Bytes vtable clone, copies ptr/len into a new Vec with malloc and memcpy, and
then calls the vtable drop on the clone with the same ptr/len registers before the field token is hashed.

## Source change and inference

typed.rs is the struct-hash-fields typed.rs with one change in both structs: the data token is now
the call bytes_token(self.data.clone()), where bytes_token takes bytes::Bytes by value and returns
the value Token::Bytes(d.to_vec()). The by-value move is what reproduces the bytes. Three other spellings,
recorded in offline.log by controls.py, leave these two FDEs unmatched, giving struct_hash 38/40:

- statement-temporary: Token::Bytes(self.data.clone().to_vec()), the prior packet form; the clone lives to the
  end of the token array statement.
- scoped-let-clone: a block with let d = self.data.clone() around the token.
- block-in-token: the same block inside Token::Bytes; ptr/len are reloaded from the stack for the drop.

Whether the node 115 source had a named helper here is unknown; what the bytes show is that the clone is moved into
a by-value scope before to_vec.

## Reproduce

    bash research/work-items/RE-005-i3912-eip712-struct-hash-bytes/build.sh work/i3912/eip712-struct-hash-bytes-build
    python3 research/work-items/RE-005-i3912-eip712-struct-hash-bytes/verify.py --generate work/i3912/eip712-struct-hash-bytes-build --self-test
    python3 research/work-items/RE-005-i3912-eip712-struct-hash-bytes/controls.py

The build script reuses the struct-hash-fields build with this typed.rs. offline.log holds these commands with
their output.
