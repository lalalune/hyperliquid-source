# RE-011 · EIP-7702 authorization list to wire list, 0x1769260 (#3918)

Linux x86-64 hl-node #115 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
One function, 452 bytes (complete `.eh_frame` FDE 0x1769260..0x1769423). Relocation-qualified match:
the post-ThinLTO object body of the harness function equals the target in every byte outside the
9 relocation fields (417 raw-equal bytes, 36 masked, 0 unmasked unequal), each relocation symbol
decodes to exactly one distinct target destination, and the 3 referenced data literals (message,
error vtable, panic `Location`) equal the target bytes.

## Observations (offline.log, object.json)

- Direct callers: 0x176a5b7 (inside 0x176a1f0, 4609 B) and 0x176b52b (inside 0x176b400, 1166 B), both unwindowed.
- In-place collect: input elements 0x88 bytes, output elements 0x80 bytes, same allocation; a capacity whose
  byte size is not a multiple of 0x80 is shrunk with `_rjem_realloc` (`_rjem_sdallocx` when the new size is 0),
  `handle_alloc_error(8, size)` on failure.
- Per element: the 64-bit `y_parity` limb at +0x80 is compared with 0x100; on overflow
  `core::result::unwrap_failed("Uint conversion error", ..)` with the panic `Location`
  `/home/ubuntu/hl/code_Mainnet/z_vendor/alloy-eip7702/src/auth_list.rs:155:23` (file string at .rodata 0x442cf8, 68 bytes).
  Line 155 col 23 is `self.y_parity.to()` in `SignedAuthorization::y_parity` of alloy-eip7702 0.6.2 and 0.6.3
  (0.6.4 has it at line 168; 0.5.0 to 0.6.1 at line 152). The harness pins 0.6.3 (the vendor census version).
- Output element: chain_id +0x00, r +0x20, s +0x40, nonce +0x60, address +0x68, y_parity (u8) +0x7c.
- Negative controls (`verify.py --control`, one change each on a copy of harness/):
  field-wise `From` without `strip_signature` 455 B / 46 shape lines; `y_parity()` hoisted alone 452 B / 26;
  system allocator 445 B / 110; `qualify.py --no-remap` keeps the code bytes but 1 data literal (the
  `Location`) becomes unequal. `--cgu 1` inlines the function into its caller; `--cgu 256` is not discriminating (452 B / 0).

## Inferences

- Source shape: `authorization_list.into_iter().map(Into::into).collect()` with a first-party
  `From<SignedAuthorization>` that reads `y_parity()`, `r()`, `s()` first and then `strip_signature()`
  for chain_id/address/nonce. The wire struct name and declaration order are ours; only the compiled layout is proven.
- Attribution: the symbol is the generic `alloc::vec::in_place_collect::from_iter_in_place`, monomorphised for
  the node EVM wire type; its body is the inlined first-party `From` (plus the inlined alloy-eip7702 accessor).
  Counted as evm first-party for that reason. The callers are the transaction wire conversions next to
  RE-011-node115-evm-block-wire-176b890.
- Only 0x1769260 is claimed.

## Reproduce (offline after one fetch, cargo +1.95.0)

```
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-011-node115-evm-auth-list-wire-1769260/harness/Cargo.toml
python3 -B research/work-items/RE-011-node115-evm-auth-list-wire-1769260/verify.py --rebuild
python3 -B research/work-items/RE-011-node115-evm-auth-list-wire-1769260/qualify.py --rebuild
python3 -B research/work-items/RE-011-node115-evm-auth-list-wire-1769260/verify.py --control no-strip
python3 -B -m unittest tests.test_evm_auth_list_wire_1769260_115
```

No captured program is executed. No gate changes.
