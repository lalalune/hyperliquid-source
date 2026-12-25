# RE-007 #3916: pair quote token 0x3c049a0 (relocation-qualified)

- Component: `risk` (task RE-007, acceptance issue #3916). Attribution is an inference, see below.
- Target: Linux x86-64 `hl-node` #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Window: `0x3c049a0..0x3c049f6` (86 B), the complete `.eh_frame` FDE. Newly registered in
  `research/byte-windows/risk-pair-quote-token.json`. No other function in the part lists has this shape.
- Source: [main.rs](main.rs), a one-CGU binary crate (Rust 1.95.0, opt-level 3, overflow checks, no LTO).
- Result ([offline.log](offline.log), `python3 verify.py`): 84 of 86 bytes raw equal, 82 of 82 outside the one
  relocation field. Two clean builds are identical. Six negative controls are rejected (flipped built byte, flipped
  target byte, short body, placed body, missing relocation, other callee).
- Unwind: the target FDE rows (CFA rsp+8, +16 at 1, +48 at 5, +16 at 0x3a, +8 at 0x3b) are the rows of the built
  function at the same offsets (read with `readelf --debug-dump=frames-interp`, not part of verify.py).

## Observations (binary)

1. `0x3c049a0(out, rsi, rdx)` calls `0x46dfab0(&tmp, rsi, rdx)` with the two argument registers unchanged.
   `0x46dfab0` is the registered assets window `SpotMeta::pair_unique_quote_tokens`
   (RE-004-node115-stream-e1-orderbook-assets-logic-byte-matches). It writes two 16-byte slots: tag byte at +0,
   error byte at +1, u64 at +8.
2. Slot 0 tag 1: returns tag 1 with slot 0s byte. Else slot 1 tag 1: tag 1 with slot 1s byte. Else equal u64
   values: tag 0 and the value at `out+8`. Else tag 1 with byte `0x0f`.
3. No rel32 call or jump reaches it. The only reference is the RELATIVE GOT slot `0x64e69e8`, used by
   `call [rip]` at `0x283b766`, `0x567c9e6` and `0x567d3d6`. They lie in the three UserOutcome executor copies
   `0x283b5b0`, `0x567c830` and `0x567d220` (RE-010-i3912-user-outcome-match, which names this slot `token`).
   `rsi` there is the Ok payload of the `quote` call `0x3c068c0` (a registered risk window).
4. The tag is tested with `cmp byte [rsp], 1; jne`, and both error paths load the byte through one pointer
   (`lea rax, [rsp+1]` / `[rsp+0x11]`, then `movzx eax, byte [rax]`).

## Inferences

- The function returns `Result<u64, E>` with a one-byte error `E` (Ok tag 0, Err tag 1, error at +1). It returns
  the quote token that both tokens of a spot pair share, and error 15 when they differ.
- The slot type has three variants: tag 1 carries the error, and the other arms carry the u64 at +8.
  Two-variant forms (`Result<u64, E>` with `?`, or a custom enum) compile to `test`/`cmp 0` instead of
  `cmp 1` or to a different error load (probe builds, not kept in this packet).
  The rebuild names the arms `Unique`, `Other` and `Many`. The names are guesses.
- Owner: `risk` follows the neighbouring lookups `0x3c068c0`, `0x3c06980`, `0x3c06b50` and `0x3c06c10`, which are
  registered as risk. The callers are action executors (`l1/src/action/user_outcome.rs`, registered as
  action-wire), so the owner may change when the outcome code is settled.

## Unknowns

- The real names of the function, the slot type and error 15.
- The stand-in callee body in main.rs is a placeholder. It is not compared, and only its address is used.
