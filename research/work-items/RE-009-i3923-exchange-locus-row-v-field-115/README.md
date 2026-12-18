# RE-009 3923: exchange Locus sub-record row field `v` (Option<u64>), rmp field writer (3 copies, matches)

Target: node #115 (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`), component **exchange**
(the functions were on the abci-p02 work list by address only).

Result: **matches.** `Compound::serialize_field("v", &Option<u64>)` on an owned `Vec<u8>` rmp serializer, compiled
twice with rustc 1.95.0 (`opt-level=3`, `overflow-checks=true`, `lto="thin"`), equals three complete `.eh_frame`
FDEs byte for byte outside its 4 relocation fields (48 relocation bytes over 1,002 B; 958 B raw-equal). The key
`v` is an immediate (`mov byte [rdi+rax], 0x76`) and is compared as an ordinary byte. `replay.py` checks every
FDE of the target and requires the three `reserve` calls of a copy to reach one function.

| FDE | Size | Raw-equal | `write_uint` | `reserve` | Direct caller |
| --- | ---: | ---: | --- | --- | --- |
| `0x2ce6990` | 334 | 318 | `0x25e9f10` | `0x231e050` | `0x2bbe3a0` |
| `0x37bd5f0` | 334 | 322 | `0x3d51450` | `0x43bd910` | `0x369e0d0` |
| `0x5ab06f0` | 334 | 318 | `0x57cfd20` | `0x5963a10` | `0x5a09530` |

## Observed

- replay.py / offline.log: the bytes, the three copies, their callees.
- Scratch scan of e8/e9 call sites (not in replay.py): `0x2ce6990` is called once, by row writer `0x2bbe3a0`
  (inline keys `T`, `t`, `P`, ..., `l`, `y`, then this field). That writer is reached from collect_seq
  `0x2227510`, which `0x2bbec80` (keys `u`, `p`, `t`) calls. `0x2bbec80` is tail-called by the 1-character-key
  field writer `0x282ffe0`, which the registered exchange Locus record writer `0x27610b0` calls. Hence component
  exchange.

## Inferred, not observed

- The value is `Option<u64>` (tag compared with 1, payload written by `rmp::encode::uint::write_uint`, `nil` 0xc0 otherwise).
  Record and field names other than the key are not recovered.
- Compilation context: `probe/` is the RE-006-node115-orderbook-fde-wave3 harness (renamed crate `locus_row_v`)
  with one added type, `OptV`, whose eight fields all use key `v`. A small stand-alone crate gives 326 B: it reloads
  the Vec capacity and pointer between the two key-byte pushes, which the target keeps in registers. Only the
  `OptV` field writer is credited here; the harness's orderbook functions are that packet's work.

## Reproduce

```sh
bash research/work-items/RE-009-i3923-exchange-locus-row-v-field-115/build.sh work/build-a
bash research/work-items/RE-009-i3923-exchange-locus-row-v-field-115/build.sh work/build-b
python3 -B research/work-items/RE-009-i3923-exchange-locus-row-v-field-115/replay.py work/build-a work/build-b
python3 -B -m unittest -v tests/test_i3923_exchange_locus_row_v_field_115.py
```

All dependencies are patched to vendored sources under `src/` (no registry crates). `offline.log` is the raw output.
