RE-011-i3922-alloy-recover-signer (Refs 3922, evm-rpc)
=====================================================

Three node #115 functions rebuilt from published crate source (alloy-consensus 2.1.1) and compared
with the target. All three are upstream code: dependency vendored-crates, component evm-rpc (the
envelope recovery is called from the reth-rpc-eth-types fork receipt assembler 0x171f7e0, registered
evm-rpc).

| start | bytes | function |
|---|---|---|
| 0x1756b90 | 956 | <EthereumTxEnvelope<TxEip4844> as SignerRecoverable>::recover_signer_unchecked |
| 0x172e060 | 533 | <TxEip7702 as SignableTransaction<Signature>>::encoded_for_signing (default method) |
| 0x14353b0 | 1089 | alloy_consensus::crypto::impl_secp256k1::recover_signer_unchecked |

Observations (offline.log)
--------------------------
- verify.py --write: 3/3 windows relocation-qualified, 2,578 B, 2,405 B raw-equal, 44 relocation
  fields, 33 symbols to 33 destinations one-to-one, LSDA call sites equal, 0 bytes differ outside
  relocation fields. 5/5 negative controls rejected.
- The scan lists two more equal-length, relocation-qualified copies of the 533 B body (0x2986a70,
  0x59f9d70). They have other callers (0x22def80, 0x5ae6250) and are not registered here.

How the build was found
-----------------------
- 0x1756b90 dispatches on the envelope tag, calls encoded_for_signing per variant, then a keccak of
  the Vec (0x1702ac0, keccak256::<Vec<u8>>, already registered), packs r, s (bswap) and v into 65
  bytes and calls the secp256k1 recovery 0x14353b0. No high-s check, so it is the unchecked variant.
- Needed: alloy-consensus feature secp256k1 (0x14353b0 is the secp256k1 backend); alloy-primitives
  feature asm-keccak with keccak-asm 0.1.6 (versions.tsv lists 0.1.6). Earlier scratch builds, not
  logged: keccak-asm 0.1.9 gave a 175 B keccak256::<Vec<u8>> that calls digest_dyn.
- Codegen-unit and caller sweep (raw sizes at the end of offline.log, scratch builds of harness/):
  codegen-units 1 inlines the trait method into r1 (1743 B); 2 and 4 give a 2462 B body; 6, 8, 12
  and 16 give the 956 B body. Without the six extra keccak256::<Vec<u8>> callers k0..k5 (cg 8)
  keccak256 is inlined and the body is 2462 B. The packet builds with codegen-units 8.

Harness
-------
harness/src/main.rs: r1 is an address-taken #[inline(never)] wrapper around the trait method; the
compared symbol in the post-LTO object is the trait method itself (see records.json symbol). r2
(checked recover_signer) and k0..k5 only shape inlining. Cargo.lock starts from the
RE-011-i3922-alloy-tx-drops lock (alloy 2.1.1, alloy-primitives 1.7.3) with secp256k1 0.30.0,
secp256k1-sys 0.10.1 and keccak-asm 0.1.6 added.

Limits
------
- The relocation fields are compared through the one-to-one symbol/destination map; their values
  are not linked by this packet.
- The secp256k1 crate version (0.30.0 here) is only shown to be consistent with these bodies; the
  C library code it calls is not compared.

Reproduce
---------
    python3 verify.py --self-test                      (committed evidence against the target)
    python3 verify.py --rebuild --target-dir DIR       (fresh build, about 2 min)
