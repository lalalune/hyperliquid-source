# RE-008 · #3915 · Consensus block clone at 0x2e32e60 (unmatched same-extent candidate)

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

0x2e32e60 (1,133 bytes, whole FDE) was on the orderbook part list p02 by address. Its two callers are
in consensus code (calls at 0x2e082fb and 0x2e1e82b), and it calls the timeout-certificate clone
0x2e30150 that [batch 21](../RE-008-node115-consensus-identity-batch-21/README.md) matched. It is
the derived `Clone` of a 304-byte consensus value, so it is registered under `consensus`.

## Result: partial

One rustc 1.95.0 ThinLTO build of `source/` gives a function with the same length (1,133 bytes) and
the same instruction count (217) as #115. 16 of 16 relocations name the expected callee or data, and
each reaches that #115 address. 848 bytes are equal outside the 64 relocation-field bytes. 221 bytes
in 30 runs differ: one register choice (rdi against rdx for one word of the timeout certificate) and
the place of the loads and stores of the three plain fields at 0x110, 0x118 and 0x11c, which shifts
the bytes after them (`offline.log`, instruction diff: 48 diff lines). The window is an unmatched
same-extent candidate, not a match.

## Observations (from the #115 bytes)

- Layout: `Vec` of 32-byte, align-1 elements at 0 (copied with one memcpy), a 248-byte value at
  0x18, an 8-byte word at 0x110, a 4-byte word at 0x118 and 20 bytes at 0x11c.
- The value at 0x18: if its first word is 0x8000000000000001, a quorum certificate at +8 is cloned
  inline (`L1Map` tree or ring, five words, 32 bytes) and the word at 0xa8 is written as
  0x8000000000000001 without reading the source. Otherwise 0x2e30150 clones a timeout certificate
  and an `Option<Qc>` at 0xa8 is cloned. That is `rules::Parent` of batch 21:
  `Qc(Qc) | Tc { tc: Tc, extra: Option<Qc> }`.
- LSDA: the `Option<Qc>` clone calls unwind to a pad that drops the timeout certificate in the
  stack slot of the first clone with 0x2df8f70 (it drops two maps, at +0 and +0x68), then frees the
  vector. The earlier calls only free the vector.
- No capacity-overflow check before the vector allocation.

## Inferences

- `Block { transactions: Vec<Digest>, parent: Parent, word110: u64, word118: u32, address: Address }`
  with `derive(Clone)`, and `Parent` deriving `Clone`. Names after `parent` are invented; only the
  widths are known.
- Node crate with one codegen unit. With 16 units the build keeps a capacity check that #115 does
  not have and grows to 1,197 bytes (control in `verify.py --rebuild`).

## Negative results (offline.log)

- `Cert { Qc, Tc }` plus a separate `Option<Qc>` field: 1,032 bytes (1 unit), 1,110 (16 units).
- All 60 declaration orders with `transactions` before `parent`: best 48 diff lines; orders with
  `parent` last give 1,129 to 1,152 bytes.
- Tail field types (u64/i64/Option<NonZeroU64>, u32/i32/[u8; 4]/(u16, u16)/char/NonZeroU32,
  [u8; 20]/[u32; 5]/(u32, [u8; 16])): nothing below 48.
- Tail fields in nested structs, `Copy` or not (variants A to H in the log): 51 or worse, or the
  clone is inlined.
- Node codegen units 1 and 2 give the same 48; 3, 4, 8 and 16 give 1,197 bytes. `rules` crate units
  1, 2 and 16 (node 1 unit): no change.

## Limits

- The code is not byte-identical. Relocation destinations are checked against expected roles, not
  linked. The sweep scripts were scratch files; their outputs are in `offline.log`.
- `source/` is the batch 21 model with `Parent: Clone` and the `Block` type added; the other
  functions in it are not part of this packet.

## Reproduce

    python3 -B research/work-items/RE-008-node115-consensus-block-clone-candidate-2e32e60/verify.py
    python3 -B research/work-items/RE-008-node115-consensus-block-clone-candidate-2e32e60/verify.py --rebuild
