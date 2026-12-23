# RE-018 i3924: alloy-consensus TxEip4844 SignableTransaction::signature_hash (3 windows, 1,695 B, upstream)

Linux x86-64 node #115 (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
Issue #3924. Component **foundation**, dependency **vendored-crates** (alloy-consensus 2.1.1 generic code, MIT OR Apache-2.0;
not first-party credit). Static analysis only; the node binary was never run.

## Result

`crate/` (MIT) calls `<TxEip4844 as SignableTransaction<Signature>>::signature_hash` through a function pointer
(rustc 1.95.0, thin LTO, 16 codegen units, tikv-jemallocator 0.6.0; alloy-consensus 2.1.1, alloy-primitives 1.6.1 with
`asm-keccak`, bytes 1.11.1; the rest of the lockfile comes from RE-002-i3929-alloy-rlp-vendor-census). Three node FDEs equal
the rebuilt function outside their relocation fields (`offline.log`):

| node FDE | bytes | caller (not registered) |
|---|---|---|
| `0x1716f60` | 565 | `0x1756b90` (956 B) |
| `0x2986420` | 565 | `0x22def80` (5,261 B) |
| `0x59f9890` | 565 | `0x5ae6250` (5,786 B) |

The body is `keccak256(self.encoded_for_signing())` with `encoded_for_signing` inlined: `Vec::with_capacity`, the type
byte 3, the RLP list header, `rlp_encode_fields` through the GOT (`0x142aee0`) with a `Vec<u8>` `BufMut` vtable, then a
codegen-unit-local `alloy_primitives::keccak256::<Vec<u8>>` (for `0x1716f60`: `0x1702ac0`, already registered by
RE-002-i3929-alloy-rlp-vendor-census).

## Limits

- Relocation fields are masked. Four per copy are listed as unproven in `offline.log`: the two GOT slots (`0x64df900`,
  `0x64df8f8`; their targets `0x142b800` and `0x142aee0` are the TxEip4844 `RlpEcdsaEncodableTx` helpers) and the
  `BufMut` vtable, which is a different CGU-local copy in each instance. The keccak256 and `do_reserve_and_handle` callees
  also differ per copy; the three windows share one compiled body.
- Build devices, not node code: calling through a function pointer keeps `signature_hash` out of line, so its single
  callee `encoded_for_signing` is inlined into it; direct `inline(never)` wrappers instead inline `signature_hash` and leave
  `encoded_for_signing` out of line. Two extra `keccak256(Vec<u8>)` calls in `main` keep keccak256 out of line.
  bytes 1.11.1 (shared-findings version) is needed: with 1.12.2 the `put_u8` pushes use `grow_one` instead of `reserve`.
- No component gate changes.

Reproduce: `python3 research/work-items/RE-018-i3924-alloy-eip4844-signature-hash/verify.py --build`.
