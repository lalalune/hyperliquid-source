# RE-009 3923: Clearinghouse oracle field `mpcg`, rmp_serde field writer (3 copies, matches)

Target: node #115 (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`), component **risk**
(the code is a field of the Clearinghouse oracle; the functions were on the abci-p02 work list by address only).

Result: **matches.** One clean-room source function, compiled twice with rustc 1.95.0
(`opt-level=3`, `overflow-checks=true`, `lto="thin"`, `codegen-units=16`), equals three complete
`.eh_frame` FDEs byte for byte outside its 3 relocation fields (36 relocation bytes over 894 B; 862 B raw-equal).
`replay.py` checks every FDE of the target, so the match count is exhaustive for this body.

| FDE | Size | Raw-equal | `write_str` | `collect_map` | Caller (struct writer) |
| --- | ---: | ---: | --- | --- | --- |
| `0x2e48b30` | 298 | 286 | `0x25e8750` | `0x2265670` | `0x2d18e80` |
| `0x391ad00` | 298 | 288 | `0x41c6110` | `0x4190f90` | `0x38b9390` |
| `0x520d3d0` | 298 | 288 | `0x57cf860` | `0x5299f70` | `0x5180a30` |

## Observed (offline.log, replay.py)

- Each copy loads key `mpcg` (4 bytes, checked in `.rodata` at the relocated address), writes it through an
  out-of-line `rmp::encode::write_str` when the serializer's struct-map byte (`[ser+0xb]`) is set, then builds a
  9-word iterator over a two-variant value and passes it by pointer to an out-of-line collection writer.
- The value's discriminant is the capacity niche `0x8000000000000000` at offset 0: niche = B-tree
  (root `+8`, height `+0x10`, length `+0x18`), otherwise a VecDeque (cap, buf `+8`, head `+0x10`, len `+0x18`)
  with 48-byte rows (`lea x,[x+x*2]; shl x,4`).
- Each copy has exactly one direct caller. The callers write keys `pxs2`, `err_dur_guard`, `ror`, `msoe`, `e`,
  `g`, `lmpe` before calling this function; their own callers (`0x27502f0`, `0x4481b40`, `0x5aec940`) write
  Clearinghouse keys (`meta`, `user_states`, ..., `oracle`, `total_net_deposit`, ...) and call them right after key `oracle`.
  (Caller facts come from a scratch scan of e8 call sites, not from replay.py.)

## Inferred, not observed

- The value type is the `L1Map<u64, V>` of the RE-009-i3923-abci-rmp-serde-wave12 harness (`Large(BTreeMap)`,
  `Small(VecDeque<(K, V)>)`), with a 40-byte `V`, serialized by `collect_map` over an iterator newtype. The newtype
  matters: building the inner enum first and then wrapping it is what makes LLVM merge the iterator stores of both
  variants into one block, as the target does. The value stand-in `BigVal<5>` is not the real type; it only fixes
  the row size, and its writer runs inside `collect_map`, which is not part of these windows.
- The owner struct's name and the real row type are not recovered; the key is the only name observed.
- The three copies sit in three codegen units of the node binary (different `write_str`/`collect_map` copies).

## Reproduce

```sh
bash research/work-items/RE-009-i3923-risk-oracle-mpcg-l1map-115/build.sh work/build-a
bash research/work-items/RE-009-i3923-risk-oracle-mpcg-l1map-115/build.sh work/build-b
python3 -B research/work-items/RE-009-i3923-risk-oracle-mpcg-l1map-115/replay.py work/build-a work/build-b
python3 -B -m unittest -v tests/test_i3923_risk_oracle_mpcg_l1map_115.py
```

The probe patches every dependency to `src/node-runtime/vendor/` (no registry crates). `offline.log` is the
raw output of these commands.
