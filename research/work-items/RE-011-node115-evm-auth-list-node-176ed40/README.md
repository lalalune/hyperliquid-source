# RE-011 · wire authorization list to EIP-7702 list, 0x176ed40 (#3918)

Linux x86-64 hl-node #115 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
One function, 435 bytes (complete `.eh_frame` FDE 0x176ed40..0x176eef2). Relocation-qualified match:
the post-ThinLTO object body of the harness function equals the target in every byte outside the
5 relocation fields (415 raw-equal bytes, 20 masked, 0 unmasked unequal), and each relocation symbol
decodes to exactly one distinct target destination. No data literals are referenced.

## Observations (offline.log, object.json)

- One direct caller: 0x176dad4 inside 0x176d6c0 (5588 B, unwindowed, reached through GOT slot 0x64e22b8).
- `Vec::from_iter` into a new allocation (`SpecFromIterNested::from_iter`): input elements 0x80 bytes, output
  elements 0x88 bytes; capacity check against 0x7878787878787800, `_rjem_malloc`, `handle_error` on overflow or
  allocation failure, the input buffer freed with `_rjem_sdallocx` (also on the unwind path).
- Per element: chain_id +0x00 -> +0x00, nonce +0x60 -> +0x20, address +0x68 -> +0x28, r +0x20 -> +0x40,
  s +0x40 -> +0x60, y_parity u8 +0x7c zero-extended to the 64-bit `U8` limb at +0x80.
  This is the inverse of 0x1769260 (RE-011-node115-evm-auth-list-wire-1769260) and uses the same wire layout.
- Negative controls (`verify.py`): system allocator 419 B / 53 shape lines; `--cgu 1` inlines the function into
  its caller; `--cgu 256` is not discriminating (435 B / 0).

## Inferences

- Source shape: `wire_list.into_iter().map(Into::into).collect::<Vec<SignedAuthorization>>()` with a first-party
  `From<AuthorizationWire> for SignedAuthorization` built from
  `SignedAuthorization::new_unchecked(Authorization { chain_id, address, nonce }, y_parity, r, s)` (alloy-eip7702 0.6.3).
- Attribution: the symbol is the generic alloc `SpecFromIterNested::from_iter`, monomorphised for the node EVM wire
  type; its body is the inlined first-party `From`. Counted as evm first-party for that reason, as for 0x1769260.
- The harness is the 0x1769260 harness plus this conversion; only 0x176ed40 is claimed here.

## Reproduce (offline after one fetch, cargo +1.95.0)

```
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-011-node115-evm-auth-list-node-176ed40/harness/Cargo.toml
python3 -B research/work-items/RE-011-node115-evm-auth-list-node-176ed40/verify.py --rebuild
python3 -B research/work-items/RE-011-node115-evm-auth-list-node-176ed40/qualify.py --rebuild
python3 -B research/work-items/RE-011-node115-evm-auth-list-node-176ed40/verify.py --control system-alloc
python3 -B -m unittest tests.test_evm_auth_list_node_176ed40_115
```

No captured program is executed. No gate changes.
