# RE-002 node 115: alloy-evm conversions from consensus transactions to the revm TxEnv

Status: **7 windows, 8,375 B, equal outside relocation fields.** One rustc 1.95.0 cargo release build of a probe that
calls the published alloy-evm 0.37.1 crate (Thin<O, default codegen units, prefixed jemalloc, the crypto features of
the node) reproduces seven complete node 115 FDEs. Exception tables are equal; referenced constants, panic Locations
and vtables are equal; every relocation operand resolves consistently. This packet closes no gate. All seven are
published-crate code: they are registered with dependency `vendored-crates` under component `foundation`, and are no
first-party credit.

## Observations (from [records.json](records.json); raw commands and outputs in [offline.log](offline.log))

| Window | Bytes | Function |
| --- | ---: | --- |
| 0x143f8f0 | 854 | `<TxEnv as FromRecoveredTx<TxLegacy>>::from_recovered_tx` |
| 0x14400b0 | 1,052 | same for `TxEip2930` |
| 0x143fc50 | 1,106 | same for `TxEip1559` |
| 0x14404d0 | 1,423 | same for `TxEip4844` |
| 0x1440a60 | 1,493 | same for `TxEip7702` |
| 0x143f000 | 2,276 | the `Map<slice::Iter<SignedAuthorization>, _>::fold` with which the 7702 conversion collects its authorization list (called from 0x1440a60 at 0x1440bda) |
| 0x1436380 | 171 | alloy-consensus 2.1.1 `crypto::secp256k1::recover_signer_unchecked` (the libsecp256k1 backend) |

- Each conversion builds `TxEnv::default()`, which is `TxEnv::builder().build().unwrap()`. Its unwrap Location in
  the node is `/home/ubuntu/hl/code_Mainnet/z_vendor/revm-context/src/tx.rs:93:33`; the crates.io revm-context in the
  probe has the same line and column. So the node holds a vendored revm-context that agrees with crates.io at this
  line; nothing more about the vendored copy is shown here.
- The probe pins the versions that RE-002-node115-data-objects/versions.tsv names (alloy-eips 2.1.1, alloy-eip7702
  0.6.3, alloy-eip2930 0.2.3, bytes 1.11.1, keccak-asm 0.1.6, smallvec 1.13.2, serde_json 1.0.151), ruint 1.20.0 (see
  RE-002-node115-btree-search-keys), and alloy-primitives 1.7.3, alloy-consensus 2.1.1 and revm 41.0.0, which alloy-evm
  0.37.1 accepts. versions.tsv allows alloy-evm 0.37.1 or 0.39.0; the `src/tx.rs` files of the two releases are equal,
  so this packet does not decide between them.
- Features `secp256k1` and `asm-keccak` of alloy-evm: the fold in the node reaches libsecp256k1
  (`rustsecp256k1_v0_10_0_ecdsa_recover` and others, through 0x14353b0) and `KECCAK_ASM_SHA3_absorb` of keccak-asm.
  Without these features the fold builds 2,245 B instead of 2,276 B and does not match; the five conversions match
  either way (control run with control.py at the end of offline.log).

## Comparison

rebuild.py reuses the comparison of RE-001-node115-alt-l1map-ops and adds two kinds of private constant to it. A table
of function pointers (the `bytes` static vtable, `dyn Debug` and `dyn Error` vtables, including the nested supertrait
vtable slots of a Rust 1.95 `dyn Error` vtable) is compared as bytes outside its pointer slots, and every slot must point
to an FDE start in the node (or to an equal nested vtable). A panic Location inside a crates.io crate is compared by the
path from the crate directory on (without the version), line and column. A size-0 literal in a `.rodata.cstN` section
is cut to N bytes. These rules are local to this packet.

## Unknowns

- 0x14353b0 (1,089 B, alloy-consensus `impl_secp256k1::recover_signer_unchecked`) is equal outside its relocation
  fields, but one operand is the C static `rustsecp256k1_v0_10_0_context_no_precomp` (0x64ffaa0 in the node), which the
  shared operand resolver does not handle. It is **not** registered.
- Callers of the five conversions: no direct `call` reaches them; they are presumably reached through a jump or a
  function pointer. Which first-party code converts transactions this way is not shown here.

## Reproduce

`python3 rebuild.py` replays bodies.bin against the node. `python3 rebuild.py --build DIR` recompiles (needs rustc
1.95.0 and the crates.io sources in Cargo.lock; the build helper crates are vendored paths in this repository).
`tests/test_node115_alloy_evm_tx_env.py` checks the replay, the rejection of a changed byte or table, and the registry
rows.
