# RE-011 #3917: Bridge2 lfd field writer 0x44f9a70

Target: Linux x86-64 node #115 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Neither ELF is executed.

## Result

`probe/`, built by `cargo +1.95.0 build --offline --locked --release` (opt-level 3, ThinLTO, overflow checks, default
codegen units, vendored path dependencies only), contains a function equal to the complete FDE `0x44f9a70..0x44f9bc2`
(338 B) in every non-relocation byte: 318 of 318. Two builds are identical. Five rel32 fields (20 B) are masked;
`verify.py` checks that each one reaches the same thing on both sides: the literal `lfd`, rmp `write_str`, the chrono
`collect_str` body, `finish_grow` and `do_reserve_and_handle` (the last three as FDEs of equal length).

The function is rmp-serde 1.3.0 `Compound::serialize_field::<Option<chrono::NaiveDateTime>>` for the field `lfd` of the
Bridge2 state, with the key constant folded in. It is registered as `bridge` with dependency `vendored-crates`, like
the other Bridge2 field writers (`0x44fb690`, `0x44f7b50`, `0x44f6710`).

## Observations

- The only caller is the Bridge2 state serializer `0x44d2370` (call at `0x44d263c`). Its key literals give the field
  order: `eth_id_to_deposit_votes`, `finished_deposits_data`, `dvp`, `dvpd`, `dvs`, `lfd`, `withdrawal_signatures`,
  `withdrawal_finalized_votes`, `finished_withdrawal_to_time`, `validator_set_signatures`,
  `validator_set_finalized_votes`, `bal`, `last_pruned_deposit_block_number`, `oaw` and one more field.
- `0x44f9a70` tests the struct-map flag at serializer `+0xb` and writes `lfd`. A tag word of 0 gives nil (`0xc0`)
  pushed into the writer Vec; otherwise it calls `0x41b0a80`, which formats the value as `Debug(date) T Debug(time)`
  (chrono 0.4.38 `NaiveDateTime` serialization through `collect_str`). So `lfd` is `Option<NaiveDateTime>`, with
  the `NonZeroI32` date as the niche.
- Growth failure stores io error kind `0x26` (OutOfMemory) from `try_reserve`: the writer is the rmp-serde
  `FallibleWriter`, so the state is serialized with `rmp_serde::to_vec_named`.
- `Ok(())` is stored as `0x8000000000000004`.

## Inferences (needed for byte equality)

- The probe defines the state type in a separate library crate (`probe/l1`) and serializes it from the binary with
  `to_vec_named`. Earlier scratch builds (rustc 1.97.1, not committed) inlined the field writer into the parent when
  the struct was in the binary crate, and inlined the key write with a borrowed `Vec<u8>` writer. Those two
  variants were not repeated with rustc 1.95.0.
- Field types other than `lfd` are stand-ins chosen to give the parent 15 fields; they are not claimed.
- The compiler must be rustc 1.95.0. A scratch build with rustc 1.97.1 placed the `Ok` niche of
  `Result<(), rmp_serde::encode::Error>` at `0xffffffffffffffff`, so the success store differed.

## Limits

- Only `0x44f9a70` is claimed. `0x41b0a80` and `0x44fb970` (both registered by other packets) also come out equal in
  scratch builds of this probe but are not re-registered or re-checked here. `write_str` is 1,184 B in the probe
  against 1,270 B in the target, so it is checked by name only. The parent `0x44d2370` is not reproduced.

## Reproduce

```
python3 research/work-items/RE-011-i3917-bridge-lfd-field/verify.py
```

`--write` regenerates `records.json` and `body.bin`; without it the run fails on drift. `offline.log` holds the run.

### Replay with different link addresses (#17906)

The original verifier failed at the raw record comparison on Linux x86-64
with rustc 1.95.0. Both new builds agreed with one another. Their function
differed from the archived probe at ten bytes within the five rel32
operands. The archive has 320 raw bytes in common with #115, the fresh
build 321. Both have all 318 bytes outside those operands in common with
the node. See [the raw offsets and controls](relocation-replay.log).

On a regular replay both archive digests must match the registry. The
verifier reproduces the full recorded comparison from the archived bytes
and reports the fresh comparison separately. Each build must independently
resolve the literal and all four callees in its own ELF. Comparing the two
builds still requires exact equality, including all displacements. The
original evidence, five fields, and limits on callee identity are unchanged.
