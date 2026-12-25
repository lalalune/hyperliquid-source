# node-runtime validator -> signer filter_map closure (node 115 0x5a321c0)

One window, 161 bytes, `[0x5a321c0, 0x5a32261)` (complete .eh_frame FDE).

## Observed (static, node 115 a6e2897c...)
- The closure takes `&mut env` and `&[u8; 20]`; it copies the 20-byte key onto the stack and calls the
  staking lookup `signer_of` (0x3c3f5a0, packet RE-008-i3928-staking-profile-signer-115) through GOT slot
  0x64e4f48 (R_X86_64_RELATIVE to 0x3c3f5a0).
- Ok is the u16 niche value 0x1a2; on Ok it writes `Some((key, signer))` (tag byte + 2 x 20 bytes); on Err it
  calls the out-of-line error drop 0x5a4a6f0 (already registered as an exact copy of the shared error drop)
  and writes `None`.
- Its only callers are 0x5ba2289 and 0x5ba255c inside a `Vec` collect over `btree::map::Iter::next`
  (0x5ba2240), called from 0x5a70660, which references the text "unexpected validator and signer changes: ".
  That is why the window is attributed to node-runtime, not foundation.

## Reconstruction
`signers.rs`: `users.iter().filter_map(|u| signer_of(state, *u).ok().map(|s| (*u, s))).collect()` with
`signer_of` as an extern crate function taking the key by value. `Error` is a layout stand-in (u16 tag,
112 bytes, first free tag 0x1a2, drop glue large enough to stay out of line); the real error type is not
recovered here.

## Result
`verify.py --rebuild` (rustc 1.95.0, opt-level 3, overflow checks, 16 codegen units): 153 of 153
non-relocation bytes equal, 155 of 161 raw-equal; the two relocation fields resolve to the GOT slot of
signer_of and to 0x5a4a6f0. Every single-byte target mutation is rejected. Rejected controls: key by
reference (144 bytes), a smaller Error drop (216 bytes, drop inlined), tag range ending at 0x1a0 (Ok niche
moves). Raw output in `offline.log`.

Relocation-masked compiled match of the closure only; the collect function 0x5ba2240 and the caller are not
claimed here.
