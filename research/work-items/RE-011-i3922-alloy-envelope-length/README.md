RE-011-i3922-alloy-envelope-length (Refs 3922, evm-rpc)
======================================================

One node #115 function rebuilt from published crate source and compared with the target:
0x1756750 (1085 B) = alloy-eips 2.1.1 default method Encodable2718::network_len for
EthereumTxEnvelope<TxEip4844> (alloy-consensus 2.1.1), the body behind alloy_rlp::Encodable::length.
Upstream code: dependency vendored-crates, component evm-rpc (it sits beside the envelope
recover_signer_unchecked 0x1756b90 of RE-011-i3922-alloy-recover-signer and is called from 0x1720370,
next to the evm-rpc receipt assembler 0x171f7e0).

Observations (offline.log)
--------------------------
- verify.py --write: 1/1 window relocation-qualified, 1,085 B, 1,014 B raw-equal, 18 relocation
  fields, 13 symbols to 13 destinations one-to-one, LSDA call sites equal, 0 bytes differ outside
  relocation fields; 5/5 negative controls rejected.
- The callees are the per-type rlp_encoded_length_with_signature / eip2718_encoded_length functions
  (registered alloy-consensus windows) and core::num::overflow_panic::add.
- With the ruint 1.21.1 lock (nybbles 0.4.9, alloy-trie 0.9.9) the same harness gives 1,091 B at
  codegen-units 6 and 16 (end of offline.log): the inlined U256 bit-length code differs.

Version choice
--------------
ruint 1.18.0 is one of the two ruint releases versions.tsv lists for #115 (1.18.0 and 1.21.1).
ruint 1.18.0 cannot be locked with nybbles 0.4.9, so the lock takes nybbles 0.4.8 (the versions.tsv
pick) and alloy-trie 0.9.5 (one of the two versions.tsv picks). The rest of the lock is the
RE-011-i3922-alloy-recover-signer lock.

Harness
-------
harness/src/main.rs is the recover-signer harness plus e1 (alloy_rlp::Encodable::length on the
envelope). The companions (r1, r2, k0..k5) are kept because a harness with e1 alone inlines
network_len into e1 (scratch build, not logged: 1015 B e1).

Limits
------
Relocation fields are compared through the one-to-one symbol/destination map; their values are not
linked by this packet. The scan also lists 0x2986a70 and 0x59f9d70 (533 B encoded_for_signing
copies with other callers); they are not registered here.

Reproduce
---------
    python3 verify.py --self-test
    python3 verify.py --rebuild --target-dir DIR       (fresh build, about 2 min)
