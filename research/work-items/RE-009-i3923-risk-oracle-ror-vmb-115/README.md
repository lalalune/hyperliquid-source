# RE-009 3923: Clearinghouse oracle `ror.ktm` row writer, rmp_serde (1 window, matches)

Target: node 115 (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`), component **risk**.
The function was on the abci-p02 work list by address only; its caller chain puts it in the Clearinghouse oracle.

Result: the clean-room build compiles `<VmbRecord as Serialize>::serialize` to 789 B, and it equals the complete
.eh_frame FDE `0x2d21190..0x2d214a5` (789 B) outside its 13 relocation fields (737 B raw-equal, 52 B relocation).
Every relocation resolves in #115 to a consistent destination: rmp `write_map_len` 0x25e7670, `write_array_len`
0x25e7940, `write_str` 0x25e8750, `write_uint` 0x25e9c70, `collect_map` 0x22604e0, the BucketGuard serializer
0x2c7dd90, `finish_grow` 0x231dc90 and `do_reserve_and_handle` 0x231e050, and the three key strings read `v`, `m`, `b`
in .rodata (replay.py checks each; offline.log has the output).

## Observed (disassembly of #115)
- 0x2d21190 writes a 3-field struct: array/map length 3 chosen by the serializer config byte `[ser+0xb]`, then keys
  `v`, `m`, `b`. `v` is an enum at offset 0: cap niche 0x8000000000000000 selects a BTreeMap (root @8, height @0x10,
  len @0x18), otherwise a VecDeque of 48-byte entries; a 9-word iterator is built and passed to 0x22604e0.
  `m` is the word at 0x30, written as nil (0xc0, inline Vec push with grow) when zero and through `write_uint` otherwise.
  `b` at 0x20 goes out of line by pointer to 0x2c7dd90, the registered BucketGuard (last_bucket, bucket_millis) serializer.
- The third key test is `cmp byte [r14+0xb],1; jne`, the first two `cmp ..,0; je`.
- Only direct caller: 0x2239600 (rmp_serde collect over the rows), whose only caller 0x25d63c0 writes keys
  `ktm`, `utl`, `roc`, `pxdg` and passes `ktm` to 0x2239600. 0x25d63c0 is called by 0x2d18e80 after key `ror`;
  0x2d18e80 (keys `pxs2`, `err_dur_guard`, `ror`, `msoe`, ..., `mpcg`) is the Clearinghouse oracle writer that
  0x27502f0 (keys `meta`, `user_states`, ..., `oracle`, ...) calls. Same owner chain as RE-009-i3923-risk-oracle-mpcg-l1map-115.
- 0x2d21860 (781 B, registered by RE-009-i3923-abci-rmp-serde-wave9 as Local781) is a sibling layout with
  `m: Option<f64>` and `v` not at offset 0.

## Inferred, not observed
- Type names (`VmbRecord`, `BucketGuard`), the row value type (a 40-byte stand-in `BigVal<5>`) and
  `m: Option<NonZeroU64>` are inferred from the code; only the keys are names from the binary.
  `repr(C)` pins the observed field offsets.
- Build devices, not claims about the node: the probe is a cut-down copy of the RE-009-i3923-abci-rmp-serde-wave9
  harness (same crate pins, same `LocalL1Map` newtype iterator, `m1`/`m2` `to_vec_named`/`to_vec` drivers), and
  `BucketGuard::serialize` calls `black_box(self)` so LLVM keeps `&self` as a pointer argument as the target does.
  Scratch builds (not logged here, so only a note): without that device the record writer came out at 803 B, and the
  full wave9 harness with the wave9 `OutPad<2>` stand-in for `b` also gave 789 B and the same match.

## Reproduce
```
bash research/work-items/RE-009-i3923-risk-oracle-ror-vmb-115/build.sh work/build-a
bash research/work-items/RE-009-i3923-risk-oracle-ror-vmb-115/build.sh work/build-b
python3 -B research/work-items/RE-009-i3923-risk-oracle-ror-vmb-115/replay.py work/build-a work/build-b
python3 -B -m unittest -v tests/test_i3923_risk_oracle_ror_vmb_115.py
```
