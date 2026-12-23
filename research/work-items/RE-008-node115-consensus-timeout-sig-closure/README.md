# Consensus timeout-certificate signature closure (node 115 0x5942cc0)

One window, 249 bytes, `[0x5942cc0, 0x5942db9)` (complete .eh_frame FDE).

## Observed (static, node 115 a6e2897c...)
- Called only at 0x564c1a0 and 0x564c520 (two iteration helpers, 0x564c120 and 0x564c4b0); it is an
  `FnMut` closure reached through `&mut F` (`rsi` points at a pointer to the capture block).
- Captures, in order: a 16-byte context pair, a reference whose `+0x88` field is the certificate round, and the
  stake map. Arguments: the 20-byte signer and a row whose first word is a round and whose signature follows at `+8`.
- It allocates 0x38 bytes with `_rjem_malloc`, fills `{ctx_pair, tc_round, row_round, signer}` (the 56-byte
  `TimeoutPayload` of packet RE-008-i3926-signing-admit-timer-115), wraps it as `SigningPayload` variant 2 and
  calls the consensus verifier 0x57e8bd0 through its GOT slot. `true` gives tag 0x2e (Ok), `false` tag 9; the box is
  freed with `_rjem_sdallocx(ptr, 0x38, 0)`.
- Owner table (RE-001-node115-function-owners) lists 0x5942cc0 as consensus (lead, inventory rule); its two
  callers are listed as abci leads. The window is registered under consensus.

## Reconstruction
`harness/`: a std-only cargo crate (ThinLTO, opt-level 3, overflow checks, 16 codegen units, prefixed jemalloc shim
as in tikv-jemallocator). The closure binds `TcEntry { round, sig }`, copies `round` first and builds the payload
with an inlined `TimeoutPayload::new(ctx_pair, tc, round, signer)`; source order of these steps changes the
instruction schedule and stack slots, which the rejected controls show. `Tc`, `TcEntry`, the stake map key/value and
`ConsensusError` beyond tags 9 and 0x2e are layout stand-ins. The final link fails on purpose (no jemalloc or
verifier), and the post-ThinLTO object is compared.

## Result
`verify.py --rebuild`: 225 of 225 non-relocation bytes equal (231 of 249 raw-equal). The six relocation fields resolve
to `_rjem_malloc` 0x6355830, the verifier 0x57e8bd0, `_rjem_sdallocx` 0x635de30 (twice), `handle_alloc_error`
0x141e251 (via their GOT slots) and `_Unwind_Resume` PLT 0x63f0a50. Every single-byte target mutation is rejected.
Rejected source controls: an inline struct literal instead of the constructor, building the box in one expression
(244 bytes), and tag 8 for the failure. Raw output in `offline.log`.

Relocation-masked compiled match of the closure only; the iteration helpers 0x564c120 and 0x564c4b0 are not
claimed.
