# RE-001 #3925: vaults createVault address entry `0x46dba10`

- Target: node #115 `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Component: `vaults` (issue #3925). Task: close one of the 16 uncovered vaults FDEs.
- Window: `0x46dba10..0x46dbb9f` (399 B, complete `.eh_frame` FDE), registered in
  `research/byte-windows/vaults-3925-dec24.json` as `node115-i3925-ca-46dba10`.
- Result: the rebuilt post-ThinLTO function has the FDE length and is **equal outside the 13 relocation
  fields** (348 of 399 bytes raw-equal; the 51 other bytes all lie in the 13 four-byte relocation fields; 347 one-bit changes of the target body
  rejected). 105 of 105 instructions equal in sequence.

## Prior work

`RE-005-node115-vault-address-derivation` (#6587) read this entry's semantics: what it copies from the
request, the option tag stored as 0, the call to `0x38d2ef0` (rmp-serialize + Keccak-256), the first
20 result bytes and the result word `0x1a2`. That packet pinned facts; it did not compile the function.
New here: a compiled reconstruction of the whole body, its byte window, and one source-form inference
(below).

## Reconstruction (`harness/l/src/lib.rs`)

```rust
pub fn vault_address(creator: H160, req: &CreateVault) -> Result<H160, L1Err> {
    let mut req = req.clone();
    req.max_usdc_fee = None;
    let h = hash(&(creator, req));          // 0x38d2ef0
    let mut a = [0u8; 20];
    a.copy_from_slice(&h[..20]);
    Ok(H160(a))
}
```

Observed and reproduced by the build:

| Fact | #115 evidence |
| --- | --- |
| `name` (+0x10) cloned first, then `description` (+0x28): `_rjem_malloc` + `memcpy`, capacity = length | `0x46dba2c..0x46dba99` |
| the fee option is cloned (payload `+8` copied) and then its tag set to 0 | `0x46dbaae`, `0x46dbad5`, `0x46dbade` |
| record `(H160, CreateVault)`: creator at +0, request at +0x18 | `0x46dbac1..0x46dbae7`; the drop glue `0x46eebb0` is equal to the rebuilt `drop_in_place<(H160, CreateVault)>` (packet verdict `function equal`) |
| `Ok` is the `u16` niche `0x1a2` of the L1 error (418 error variants before it) with the address at +2 | `0x46dbb21..0x46dbb34` |
| the entry is not internal: it returns the out pointer in `rax` | `0x46dbb39`; the three callers use GOT slot `0x64e7878` |
| `hash` is a direct call to a local instance | `0x46dbaf6` |

Masked references (`census.json`): `_rjem_malloc` / `_rjem_sdallocx` (GOT, not in the build),
`memcpy` (GOT), `raw_vec::handle_error` (GOT, function equal), `hash` stand-in -> `0x38d2ef0`
(`function differs`: the stand-in is 75 B, the target 517 B; only the call is compared),
`drop_in_place` -> `0x46eebb0` (function equal), `_Unwind_Resume` (PLT).

### Inferred, not observed

- **`description` is a one-field wrapper around `String`** (`Text` in the harness; its #115 name and any
  other traits are unknown). With a plain `String` the body has the same length and registers but the
  three description stores come after the name stores (negative control in `offline.log`: 102 of 105
  instructions equal in sequence). Tried without effect before this: 7 clone/`None` forms, by-value
  and by-reference creator, 6 field declaration orders, a separate type crate, manual `Clone`
  (inline and non-inline), wrapper types for the fee, opt-level / LTO / codegen-unit / overflow-check
  changes, and a wrapper on `name` instead (0.962). The wrapper on `description` is the only form tried
  that reproduces the store order; it is a codegen inference, not a recovered type.
- The field declaration order is taken from the key order of the request map serializer `0x46c9450`
  (`name`, `description`, `initialUsd`, `nonce`, `maxUsdcFee`).
- `L1Err` here is 417 unit variants plus one payload variant, enough to give `Ok` the tag `0x1a2`; it is
  not the #115 error type.
- `hash` is a stand-in that may unwind; it does not serialize or hash.

## Reproduce

From the repository root, with rustc 1.95.0 (`rustup` toolchain `1.95.0`), offline, no registry
packages (`Cargo.lock` has 0 `registry+` entries; std only). The driver uses a zero-C `_rjem_*`
`GlobalAlloc` shim (same call shapes as `tikv-jemallocator` 0.6.0); no jemalloc is linked, so the
final link ignores the unresolved `_rjem_*` symbols and the binary is never run. The comparison reads
the post-ThinLTO objects kept by `-Csave-temps`.

```sh
P=research/work-items/RE-001-i3925-vaults-create-address-entry
sh $P/rebuild.sh work/ca-target             # new empty directory
python3 -B $P/insdiff.py work/ca-target/release/deps
python3 -B $P/packet.py --packet $P --verify
(cd $P && sha256sum -c MANIFEST.sha256)
```

`packet.py` is a copy of `RE-001-i3925-p01-withdraw-gate/packet.py` (unchanged). `offline.log` holds
the output of the commands above and the negative control.

## Limits

One function. The callers `0x2bdd3b0`, `0x54a45a0`, `0x54a4cb0` (1,794 B each) remain uncovered; the
`hash` callee `0x38d2ef0` is covered by another window (`node115-i3914-utils-rmp-keccak-38d2ef0`).
No runtime behaviour is claimed; the address derivation itself is reproduced by
`src/node115-vault-address`.
