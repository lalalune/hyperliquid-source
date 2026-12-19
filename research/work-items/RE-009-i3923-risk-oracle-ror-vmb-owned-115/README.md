# RE-009 3923: Clearinghouse oracle `ror.ktm` row writer, owned-Vec rmp_serde instance (1 window, matches outside relocations)

Target: node 115 (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`), component **risk**.
The function was on the abci-p02 work list by address only; its caller chain puts it next to the borrowed-writer
instance of the same row type (RE-009-i3923-risk-oracle-ror-vmb-115, 0x2d21190).

Result: the clean-room build compiles `<VmbRecord as Serialize>::serialize` for the owned `Vec<u8>` rmp_serde
serializer to 930 B, and it equals the complete .eh_frame FDE `0x2d214b0..0x2d21852` (930 B) outside its 11
relocation fields (886 B raw-equal, 44 B relocation). replay.py resolves every relocation in #115 to one consistent
destination: `collect_map` 0x2226240, `write_uint` 0x25e9f10, the BucketGuard serializer 0x2c7dea0 and
`do_reserve_and_handle` 0x231e050 (8 sites). offline.log holds two builds, the replay and the unit tests.

## Observed (disassembly of #115)
- 0x2d214b0 writes the same 3-field struct as 0x2d21190 (keys `v`, `m`, `b` in that order, map or array header
  chosen by the config byte `[ser+0xb]`), but every byte goes straight into the output `Vec<u8>` (inline push with
  `do_reserve_and_handle` on a full buffer), so the keys are immediate bytes (`0xa1 'v'`, `0xa1 'm'`, `0xa1 'b'`)
  and there is no `write_str` call.
- `v` at offset 0 is the BTreeMap / VecDeque hybrid (cap niche 0x8000000000000000), iterated by a 9-word iterator
  passed to `collect_map` 0x2226240; `m` (word at 0x30) is nil (0xc0) when zero, else `write_uint`; `b` at 0x20 goes
  by pointer to 0x2c7dea0.
- Only direct caller: 0x2287dd0 (579 B), which is called from 0x2239600 (the `ktm` row collect named in the sibling
  packet) and from 0x22613f0 (two sites).

## Inferred, not observed
- Type and field names other than the keys (`VmbRecord`, `BucketGuard`, `RowVal`), the 40-byte row stand-in and
  `m: Option<NonZeroU64>` are inferred from the code. `repr(C)` pins the observed offsets.
- Build devices, not claims about the node: the probe is a copy of the orderbook owned-Vec harness used by
  RE-009-i3923-exchange-locus-row-v-field-115 (same crate pins, `ExtHybridMap` newtype iterator, company structs and
  `to_vec_named`/`to_vec` drivers), and `BucketGuard::serialize` calls `black_box(self)` to keep `&self` as a pointer.

## Reproduce
```
bash research/work-items/RE-009-i3923-risk-oracle-ror-vmb-owned-115/build.sh work/build-a
bash research/work-items/RE-009-i3923-risk-oracle-ror-vmb-owned-115/build.sh work/build-b
python3 -B research/work-items/RE-009-i3923-risk-oracle-ror-vmb-owned-115/replay.py work/build-a work/build-b
python3 -B -m unittest -v tests/test_i3923_risk_oracle_ror_vmb_owned_115.py
```
