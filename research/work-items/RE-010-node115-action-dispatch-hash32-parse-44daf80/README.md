# RE-010: node 115 0x44daf80, 32-byte value parser, base58 or 0x hex (1 FDE, 580 bytes)

- Component: action-dispatch (its only callers; found during evm part work, issue 3918). Target: Linux x86-64
  hl-node 115, artifacts/node/115/hl-node, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
  Unrebased ELF VAs. Static analysis only; no captured program ran.
- Claim: **matches outside relocation fields**. 0x44daf80..0x44db1c4 is one complete .eh_frame FDE. The rebuilt body
  has the same 580 bytes; 541 are raw-equal and the other 39 lie in its 12 relocation fields (records.json,
  offline.log). The relocation fields bind 9 distinct targets one-to-one. No gate changes.

## Observations (offline.log, records.json)

- Signature: sret 0x70-byte Result (rdi), string pointer and length (rsi, rdx), bool flag (ecx). Ok writes tag 0x1a2
  and the 32 bytes at +2; every failure writes tag 0xbb with no payload.
- Flag set: a bs58 DecodeBuilder (input, alphabet 0x7d3118, check byte 2 = Check::Disabled) is decoded onto a new Vec
  by the DecodeTarget::decode_with instance at 0x3d9e6a0; the result is checked against 0x110006 (the Ok niche of
  bs58::decode::Error with the check feature), then the Vec must hold exactly 32 bytes. 0x7d3118 holds the bs58 Bitcoin
  alphabet (128-byte decode table, then the 58 characters); verify.py checks it.
- Flag clear: the string must start with 0x (cmp word 0x7830). The unused 0xbb error of an eager ok_or is built and
  dropped through drop_in_place::<L1Error> 0x44e0810. The rest must be at most 64 digits (cmp r14,0x40; ja), and is
  formatted with the rustc 1.95 template at 0x7d310d (bytes 02 30 78 c3 30 00 00 28 40 00 00, the string 0x{:0>64})
  through alloc::fmt::format_inner (GOT slot 0x64df6e8 to 0x141e3a0), decoded into a [u8; 32] by const-hex
  decode_to_slice_inner (GOT slot 0x64e1e48 to 0x167a9c0), and the String is freed with _rjem_sdallocx.
- Both arms join one Ok tail. The function is reached only through the GOT slot 0x64e7b68 (one R_X86_64_RELATIVE
  relocation), called from 0x2c33d19, 0x55778d4 and 0x55782e4, which lie in unregistered functions that
  RE-001 owners.tsv gives the lead component:action-dispatch (0x2c33880, 0x55774c0, 0x5577ed0). The 0x2c33d19
  caller first rejects strings longer than 100 bytes.

## Source (harness/)

rustc 1.95.0, opt-level 3, overflow-checks, thin LTO, codegen-units 5; bs58 0.5.1 with the check feature,
const-hex 1.14.0, tikv-jemallocator 0.6.0 (Cargo.lock; versions.tsv lists bs58 0.5.1 and const-hex 1.14.0/1.14.1).
verify.py builds with cargo rustc -- -C save-temps and reads the post-LTO objects. The function is

```rust
pub fn parse_hash32(s: &str, base58: bool) -> Result<[u8; 32], L1Error> {
    let out: [u8; 32] = if base58 {
        let v = bs58::decode(s).into_vec().map_err(|_| L1Error::Bad)?;
        v.as_slice().try_into().map_err(|_| L1Error::Bad)?
    } else {
        let s = s.strip_prefix("0x").ok_or(L1Error::Bad)?;
        let padded = if s.len() > 64 { return Err(L1Error::Bad) } else { format!("0x{:0>64}", s) };
        const_hex::decode_to_array(&padded).map_err(|_| L1Error::Bad)?
    };
    Ok(out)
}
```

Build devices, not claims about the node: L1Error (harness/src/err.rs) is the layout model from
RE-007-i3920-qtys-result-option-wrapper plus a unit variant Bad = 0xbb. Four company modules and codegen-units 5 put
bs58 DecodeBuilder::into_vec in the codegen unit of parse_hash32 (so it is inlined and Check::Disabled folds away) and
the decode_with instance in another unit (so it stays a call, as at 0x3d9e6a0). offline.log shows that placement from
a -Zprint-mono-items diagnostic build (diagnostics only, not part of the recipe).

Negative results in offline.log: with codegen-units 16 the body is 420 bytes and calls into_vec; writing the length
check as a statement (if s.len() > 64 then return Err) gives the same 580-byte length but cmp r14,0x41; jae
instead of the target cmp r14,0x40; ja.

Inference from scratch builds during this work (not reproduced in offline.log): without the bs58 check feature the
decode result is compared with 3 and no check byte is stored; const_hex::decode_to_slice into a zeroed array adds the
zeroing; two separate Ok returns instead of one joined tail give 512 bytes.

## Unknowns

- The node names for the function, its error variant and the type the 32 bytes become.
- What the callers parse. They are unregistered action-dispatch functions; the window is credited to
  action-dispatch because those are its only callers.

## Verify

```sh
(cd research/work-items/RE-010-node115-action-dispatch-hash32-parse-44daf80 && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-010-node115-action-dispatch-hash32-parse-44daf80/verify.py
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-010-node115-action-dispatch-hash32-parse-44daf80/verify.py --rebuild
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_action_dispatch_hash32_parse_44daf80_115 -v
```
