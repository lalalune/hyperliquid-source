# RE-012 #11358: how #115 reads four tracker fields of a state file

- Component ID: ABCI state (`src/node115-abci/src/state/state_trackers.rs`) and
  node runtime (`src/hl-node/src/abci_state_file.rs`), issue #11358,
  remaining-work step "Read a #115 state file into that structure".
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: observation for the interpreted outcomes listed in
  [`records.tsv`](records.tsv); inference where marked.
- Scope: the values #115's MessagePack map reader `0x2fd7260` accepts for
  `Exchange` fields 22, 35, 36 and 52, what it stores, and the error it returns
  otherwise. Excluded: the Exchange sequence (array record) form, the
  `expected ...` text of errors, the rmp_serde depth budget, and byte identity
  of any function.

Follows [`RE-012-i11358-state-file-address-maps`](../RE-012-i11358-state-file-address-maps/README.md)
and reuses its harness. Static only: the target was not executed. No #115
state file was used (a real one needs a paid dataset sync, which is not
authorized).

## Observed in the target

1. Jump table `0x655820` sends the fields to these arms.

   | Field | Arm | Reader | Stored at | Row bytes |
   | --- | --- | --- | --- | --- |
   | 22 `hyperliquidity` | `0x2fd90a2` | `0x3090750` | `+0x440` ring, `+0x460` guard | 40 |
   | 35 `multi_sig_tracker` | `0x2fd7d0a` | `0x33c1930` | `+0x240` ring | 56 |
   | 36 `reserve_accumulators` | `0x2fd7d86` | `0x3302c50` | `+0x3c0` ring | 80 |
   | 52 `oh` | `0x2fd9674` | `0x3154b50` | `+0x400` ring | 40 |

   The row sizes agree with the checkpoint-root readers `hyperliquidity.rs`,
   `reserve_accumulators.rs` and `oh.rs` in `src/hl-node/src/checkpoint_root/`,
   which were recovered from the hashing side. Those readers had no field names.

2. The types, with fields in array order:
   - `hyperliquidity`: `struct Hyperliquidity { spot_to_range,
     ensure_order_bucket_guard }`. The map goes from a spot number to nil or
     `struct Range { order_sz, points }`; a point is `{ o, p }` with `o` an
     optional unsigned integer and `p` a `Px`. A file without
     `ensure_order_bucket_guard` gets 3,000 ms buckets (`0x30917ae`) and last
     bucket 10,512,000, which is 1971-01-01T00:00:00.
   - `multi_sig_tracker`: `struct MultiSigTracker { user_to_multi_sig_signers }`,
     a map from an address to `struct MultiSigSigners { authorizedUsers,
     threshold }`. The map is required. The reader does not compare the
     threshold with the number of members: 0 and values above it are accepted.
   - `reserve_accumulators`: a map from a spot number to `struct
     ReserveAccumulator { spot, order_ntl, max_px, ema }`, with `ema` a `struct
     DeterministicEma { num, denom, decay_duration, last_sample_time,
     n_samples }`. Only `last_sample_time` may be left out of a map (none). The
     inner `spot` is not compared with the key.
   - `oh`: a list of `[time, struct OracleSnapshot { pxs2 }]`. `pxs2` is a list
     whose elements hold exactly three prices `{ u, p, d }`. The long names
     `last_update_time`, `px` and `daily_px` are also read. A price without
     `u` gets 1970-01-01T00:00:00. The list is kept in file order; repeated or
     falling times are accepted.
3. Scalars:
   - `Px` is a non-zero integer, or an array of it and an ignored second value.
     A zero or negative one has its own text (`invalid value 0 for PxPriv when
     visiting u64`), except inside the array, where it is the plain
     `invalid value: integer 0`.
   - `Sz` is the same with zero allowed (`SzPriv`).
   - A spot number is an integer from the stream but is refused as an element of
     a bin, unlike a plain integer field.

## Inferred

- What `o`, `p`, `u` and `d` stand for is taken from the second names where #115
  has them (`u`, `p`, `d`). `o` has none.
- The three prices of an element are the three oracle kinds (`OracleKindMap`,
  `0x7bd527`); which is which is not established here.

## Not recovered

The `expected ...` text of the errors, the Exchange sequence reader and the 17
other Exchange child codecs.

## Implementation

- `node115_abci::state::state_trackers`: `Trackers`, `read_trackers`.
- `state_maps`: the map reader now takes any key type.
- Correction: an optional value as an element of a bin is refused with
  `invalid type: integer`; the shared code read it as the value itself. No
  earlier record depended on it.
- `hl-node check-reachability <file>.rmp` now ends its summary with
  `trackers=N/4` or `trackers=refused:<field>:<code>`. It still exits 4. It
  reads 41 of the 58 Exchange values.

## Evidence

- Change types: non-ui
- Proof of change: [verify.py](verify.py) authenticates the target, the four
  jump-table entries and reader calls, the inner names and the error templates;
  reruns the 4,134 interpretations (855 accepted), reads each accepted value
  back from the memory the reader built; and requires
  [records.tsv](records.tsv) to equal them. Six controls are each caught: the
  field-52 Err test `cmp $1` -> `$2`, the key `reserve_accumulatorS`, the
  default `$3000` -> `$3001`, the test of the second name `daily_px` `je` ->
  `jne`, and two changed records rows.
- Harness addition: `psllq xmm0, 0x38` at `0x374cbe6`, which
  `tools/x86_115.py` does not decode, is done in `verify.py`. Without it no
  `multi_sig_tracker` row can be read.
- Test results: `src/node115-abci/tests/state_trackers.rs` (3 tests, all
  records) and `src/hl-node/tests/abci_state_file.rs` (11 tests, one new). See
  [offline.log](offline.log), which also lists the source mutations.
- Runtime logs: [offline.log](offline.log). Only the reconstruction and its
  tests ran.

```sh
p=research/work-items/RE-012-i11358-state-file-trackers
python3 -B $p/verify.py
CARGO_TARGET_DIR=work/abci-target cargo +1.95.0 test --offline --locked --manifest-path src/node115-abci/Cargo.toml --test state_trackers --test state_maps --test state_records
CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --test abci_state_file
sha256sum -c $p/MANIFEST.sha256
```

No registry window, normalization mask, denominator or gate change.
