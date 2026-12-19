# RE-011: the node #115 EVM-log deposit filter `0x42100c0`, interpreted

- Component ID: `evm` (issue #3918; follows `RE-011-i3918-corewriter-action-json`, whose next question was where
  the block builder sends what it extracts from each log).
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Source commit / reference commit: repository `origin/main` at submission; no reference source is copied.
- Claim status: observation (interpreted outputs of the target's own instructions, cited instructions) plus
  inference (the field names; the meaning of the 32-byte context and the Rust type of the token map are not
  claimed).
- Scope included: `0x42100c0..0x42106a0` (one FDE, 1,504 B) and everything it reaches, run as real code: the
  `Received` / `Transfer` decoders `0x3897560` / `0x3897340`, the decimal scaler `0x434f910` (GOT `0x64e7ec0`),
  the sorted-deque search `0x4553270` and the decoder-error drop `0x4233010`.
- Scope excluded (stubbed): libc `memcmp` / `memcpy` / `memset` (GLOB_DAT imports `0x64dfb50`, `0x64df508`,
  `0x64df750`, no file bytes) and the jemalloc free. Byte identity of `0x42100c0` is not claimed; no byte window
  is added and no gate changes. The binary is never executed.

## Where it sits (observed)

The block builder `0x29a6b90` walks the 0x50-byte logs of each receipt (`0x29a8528..0x29a85dd`). For each log it
first calls `0x42100c0` through GOT `0x64e6e48` (`0x29a857b`: `rdi` = out at `rsp+0x450`, `rsi` = log, `rdx` =
token map at `rsp+0x8a0`, `rcx` = `[rsp+0x3f8]`, `r8` = a copy of the 32 bytes at `rsp+0x380`). If `out+0 == 1`
it pushes the 0x48 bytes at `out+8` into the Vec at `rsp+0x150` (`0x29a84db..0x29a8520`); otherwise it calls the
CoreWriter parser `0x38bf120` (GOT `0x64e6e58`, `0x29a85d7`) with the same `r8`. The other two GOT users of
`0x42100c0` are the builders `0x5601e50` (`0x5603919`) and `0x5605ee0` (`0x560792b`). The builder returns both
Vecs (`0x29a9817..0x29a984f`: `sret+0x00` deposits, `sret+0x18` CoreWriter actions) to `0x2c71250`, which turns
each deposit into a `SystemSpotSend` (tag `0xbf`, `0x2c71924`) and each CoreWriter element into its action, and
runs them (modelled in `src/exchange/src/end_block.rs`; not re-derived here).

## Behaviour (observed in the interpreted cases)

`out` is `Option<DepositRecord>`: `+0x00` tag (1 = Some), `+0x08` the 32 `r8` bytes, `+0x28` token, `+0x30`
amount, `+0x38` user (20 bytes). The 0x48 bytes the builder pushes are `+0x08..+0x50`.

1. Emitter `0x2222…22` (`0x42100da..0x4210105`, 16 + 4 bytes of `.rodata` `0x450f20` / `0x451390`): decode
   `Received(address,uint256)`. If it decodes, the amount is not zero and `[rcx]` is `Some(token)`, the record is
   `{token, amount = scale(amount, 10), user}` (`mov esi, 0xa` at `0x4210259`); a scale failure gives `None`. A
   refused decode, a zero amount or `None` in `rcx` does not return: it falls through to step 2.
2. The emitter is looked up in the token map (`0x421033f..0x421049c`). The map has two forms: `+0 ==
   0x8000000000000000` selects a `BTreeMap` (root `+8`, height `+0x10`; node keys at `+0xb8`, 20 bytes each,
   values at `+0x00`, 16 bytes each, `len` u16 at `+0x196`, edges at `+0x198`); any other `+0` is the capacity of
   a sorted `VecDeque` (`ptr +8`, `head +0x10`, `len +0x18`) of 0x28-byte rows (key at `+0`, searched by
   `0x4553270`). The row value is `token: u64` (`+0x18`) and a signed exponent byte (`+0x20`). A miss gives `None`.
3. Decode `Transfer(address,address,uint256)`; a refused decode gives `None`. The expected recipient is
   `0x2222…22` if `rcx` is `Some(token)` for this token (`0x4210526..0x421054d`), otherwise `0x20`, eleven zero
   bytes, then the token big-endian (`0x42105ab..0x42105c7`). Any other `to` gives `None` (`0x42105cc..0x42105f5`).
   Then `{token, amount = scale(value, exponent), user = from}`, or `None` when `0x434f910` refuses.

`scale` is the amount `0x434f910` returns (also reconstructed in `node115-u256-decimal-scale` and
`exchange::token_scaling`): positive exponents divide by `10^e` (truncating),
negative ones multiply; `10^|e|` must fit in `u64` (19 passes, 20 / 127 / -128 refuse) and the result must be below
`0x0ccccccccccccccc`. Topic padding bytes are ignored and trailing data is accepted (the decoders of
`deposit_logs.rs`). A nonzero `Received` amount that scales to 0 still yields a record with amount 0.

## Reproduce

```sh
python3 tools/artifacts.py verify
(cd research/work-items/RE-011-i3918-evm-deposit-log-filter && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-011-i3918-evm-deposit-log-filter/emulate.py     # ~45 s
(cd src/evm && cargo +1.95.0 test --offline --locked --test deposit_filter_115)
```

`emulate.py` interprets all 135 cases, fails if any halts, if `cases.tsv` differs from a fresh interpretation, if
the in-script model disagrees, or if a mutation control changes nothing; `--write` regenerates `cases.tsv`.
`offline.log` holds the commands and their output.

Cases (135; 72 give a record): `Received` amounts from 0 to `2^256-1` around the `10^10` step and the scale bound,
`rcx` None / `Some(0)`, short / trailing data, dirty topic padding, 1 or 3 topics, wrong signature, wrong emitter,
fall-through to a mapped `0x2222…22`; `Transfer` with exponents -128, -3, -1, 0, 1, 2, 8, 10, 18, 19, 20, 127 and
six values each, five token ids, wrong / near-miss recipients, the HYPE-token recipient rule both ways, unmapped
emitter, empty maps of both forms, 2 or 4 topics, wrong signature, short / trailing data; a 19-entry map as a
two-level `BTreeMap` and as a `VecDeque` with head 0 and 3, hit at the first, a middle and the last key, and
misses below and above.

Mutation controls (each patches one target byte; outcomes must change): `0x421025a` `0x0a -> 0x09` (HYPE
exponent, 10 change), `0x42105c6` `0x20 -> 0x21` (system-address prefix, 61 change), `0x4210549` `0x22 -> 0x23`
(HYPE recipient, 1 changes).

## Implementation and comparison

`src/evm/src/deposit_filter.rs` (new, MIT, independently written) adds `deposit_record(log, tokens, hype_token,
context) -> Option<DepositRecord>`, `token_system_address` and `scale`, built on the existing `deposit_logs`
decoders. `scale` is written locally rather than adding a dependency, so `src/evm/Cargo.toml` and `Cargo.lock`
(pinned by `RE-011-node115-part-evm-01-proof/source.sha256`) are unchanged; the interpreted cases run the real
`0x434f910`, so they check it.
`src/evm/tests/deposit_filter_115.rs` replays all 135 rows of `cases.tsv` and requires equal records. Six model
mutations were checked to fail it (HYPE exponent 9; no HYPE-token recipient rule; zero `Received` not falling
through; prefix `0x21`; bound `<=` instead of `<`; division dropping the remainder between limbs), see
`offline.log`.

`executor::extract_l1_effects` is left unchanged: it still reports only `Received` and does not scale, so it is
not this filter.

## Results and limitations

- 135 of 135 interpreted cases equal the Rust model; 3 of 3 mutation controls detected; 0 halts.
- Not established: the byte identity of `0x42100c0`; what the 32 context bytes are (the builder copies them from
  `rsp+0x380` and passes the same pointer to the CoreWriter parser); which source type the two-form token map is,
  and which form a live node holds; how the map and `rcx` are filled.
- No gate change is requested.
