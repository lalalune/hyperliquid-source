# RE-007: node #115 spot order hold 0x3c0de20 (relocation-qualified)

- Component ID: `risk` (task RE-007, acceptance issue #3916)
- Target: Linux x86-64 `hl-node` #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Window: complete `.eh_frame` FDE `0x3c0de20..0x3c0de96` (118 B, no LSDA),
  newly registered.
- Crate: `src/node115-risk-spot-try-hold` (MIT, `#![forbid(unsafe_code)]`, no
  third-party dependencies). `ext` holds ABI stand-ins for the two callees.
- Claim status: relocation-qualified (118 B, 110 raw-equal, 2 GOT relocation
  fields, 0 non-relocation differences); unwind rows equal the target FDE.
  Names and types are inferences. No gate changes.

## Observations (binary)

`0x3c0de20(out, self, spot, order)`:

1. Calls `0x3c479c0` through GOT `0x64e4ef8` with
   `(rsp, self+0x10, spot, [order+0x2c] ^ 1, [order+0x10], [order])`, the same
   callee and argument shape as the registered spot hold release
   `0x3c0daf0` (`spot_token_wei(meta, spot, !is_buy, sz, px)`).
2. If the returned option word at `rsp+8` is not 1, writes
   `0x8000000000000012` to `*out`.
3. Otherwise calls the spot hold raise `0x3bf4b00` through GOT `0x64e5af8`
   with `(self, order+0x18, token, wei)`; a true result writes
   `0x800000000000001b`, false writes `0x8000000000000012`. Returns `out`.
4. No rel32 call or jmp reaches `0x3c0de20`; GOT slot `0x64e5b10` is used by
   `call [rip]` in `0x23f0a80`, `0x5905cf0` and `0x590da50` (`callers.py`).

## Inferences

- The order record has `px` at `+0`, `sz` at `+0x10`, the 20-byte user at
  `+0x18` and `is_buy` at `+0x2c`; field names follow the hold release packet.
- The result is a 24-byte enum whose dataful variant starts with a
  `String`/`Vec` capacity, so unit variants are stored as
  `0x8000000000000000 + k`; `0x12` (no hold) and `0x1b` (held) are two of
  them. What they mean is unknown.
- Source order matters: reading `is_buy`, `sz`, `px` into locals before
  borrowing `meta` is the only one of five tried forms with no byte
  difference (`scan.sh`, archived in `offline.log`): direct arguments and
  `== false` leave 14 differing bytes, `let base = !is_buy` first and a
  `match` leave 10. These are scheduling differences in the argument setup.

## Unknowns

- The three callers (`0x23f0a80`, `0x5905cf0`, `0x590da50`) are not
  registered or identified, so the meaning of the status values and of the
  `order` type is open. `0x3c479c0` itself is not reconstructed.

## Reproduce

```
python3 research/work-items/RE-007-node115-risk-spot-try-hold/verify.py --rebuild --report
sh research/work-items/RE-007-node115-risk-spot-try-hold/scan.sh
sh research/work-items/RE-007-node115-risk-spot-try-hold/cfi.sh
python3 research/work-items/RE-007-node115-risk-spot-try-hold/callers.py 0x3c0de20
cargo +1.95.0 test --manifest-path src/node115-risk-spot-try-hold/Cargo.toml --offline --locked
python3 research/work-items/RE-007-node115-risk-spot-try-hold/register.py
```
`callers.py` needs `work/index/node-115-fde.tsv` from `make fde-index`.
Nothing here runs the captured node.
