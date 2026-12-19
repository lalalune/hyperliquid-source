# RE-012 #11358: how #115 reads twelve scalar Exchange fields of a state file

- Component ID: ABCI state (`src/node115-abci/src/state/state_scalars.rs`)
  and node runtime (`src/hl-node/src/abci_state_file.rs`), issue #11358,
  remaining-work step "Read a #115 state file into that structure".
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: observation for the interpreted outcomes listed in
  [`records.tsv`](records.tsv); inference where marked.
- Scope: the values #115's MessagePack map reader `0x2fd7260` accepts and
  stores, and the errors it returns, for fields 12, 13, 17, 23, 24, 25, 26,
  37, 38, 46, 50 and 55 of `Exchange`. Excluded: the sequence (array record)
  readers, the defaults of absent fields, the `expected ...` text of errors,
  a field given twice, and byte identity of any function.

Follows [`RE-012-i11358-state-file-absent-fields`](../RE-012-i11358-state-file-absent-fields/README.md).
Static only: the target was not executed. `0x2fd7260` was interpreted with
the shared `tools/x86_115.py` through [`emulate.py`](emulate.py) on a
one-entry map `{name: value}`; no #115 state file was used (a real one needs
a paid dataset sync, which is not authorized).

## Observed in the target

1. Jump table `0x655820` (rel32 entries, read at `0x2fd78b8` after the field
   visitor `0x64e27b0` returns tag 9) sends the twelve fields to these arms.
   Each arm reads the value marker inline and calls one helper with the
   result buffer at `rsp+0xb38` (tag 9 = Ok):

   | Field | Arm | Helper | Stored at (flag, value) |
   | --- | --- | --- | --- |
   | 12 `max_order_distance_from_anchor` | `0x2fd83de` | `0x3423120` (slot `0x64e2228`) | `rsp+0x2c0`, `+0x138` |
   | 13 `scheduled_freeze_height` (nil = None) | `0x2fd8bf4` | `0x348e980` (slot `0x64e2580`) | `+0x150`, `+0x290` |
   | 17 `post_only_until_height` | `0x2fd897d` | `0x348e980` | `+0x2b8`, `+0x480` |
   | 23 `spot_disabled` | `0x2fd93e7` | `0x3482410` (slot `0x64e2590`) | byte `+0xaf` |
   | 24 `prune_agent_idx` | `0x2fd85c8` | `0x14b7aa0` (slot `0x64dfeb0`) | `+0x2b0`, `+0x478` |
   | 25 `max_hlp_withdraw_fraction_per_day` | `0x2fd8570` | `0x3423120` | `+0x2a8`, `+0x130` |
   | 26 `hlp_start_of_day_account_value` (nil = None) | `0x2fd9547` | `0x2f65340`, name `Ntl` (`0x7db4bb`) | `+0x148`, `+0x298` |
   | 37 `partial_liquidation_cooldown` (nil = None) | `0x2fd7b29` | `0x46f3cb0` | `+0x140`, `+0x470` |
   | 38 `evm_enabled` | `0x2fd94f0` | `0x3482410` | byte `+0xae` |
   | 46 `hip3_no_cross` | `0x2fd96f2` | `0x3482410` | byte `+0xb9` |
   | 50 `dex_abstraction_enabled` | `0x2fd7a72` | `0x3482410` | byte `+0xba` |
   | 55 `pmn` | `0x2fd961c` | `0x14b7aa0` | `+0x90`, `+0x2a0` |

2. Interpreting `0x2fd7260` on 65 encodings per field (780 runs: every
   integer family at its limits, f32 and f64 including ±0, subnormals,
   infinities and NaN, nil, bools, str, bin, arrays of 0 to 3 elements,
   maps, reserved `c1`, fixext, truncated data and no value) gives these
   rules. Each run dispatched to the arm above; an accepted value wrote
   exactly the field's slots and consumed the whole value.
   - Number (`0x3423120`; 12, 25): every integer is converted to f64
     (`cfffffffffffffffff` gives 2^64, `d3...` signed), an f32 is widened
     (NaN payload kept, quieted), f64 bits are stored unchanged (NaN, ±inf).
   - Unsigned (`0x14b7aa0`, `0x348e980`; 13, 17, 24, 55): any integer marker
     with a value that is not negative (`d17fff` gives 32767). A negative one
     is `invalid value` (`0x446a6b`) with `Unexpected::Signed`.
   - Bool (`0x3482410`; 23, 38, 46, 50): only `c2` and `c3`.
   - Duration (`0x46f3cb0`; 37): the number helper, then accepted only for ±0,
     a positive subnormal or a finite value with the sign clear; otherwise
     `invalid Duration` (`0x452a10`, through `0x30466c0`). `-0.0` is
     accepted, `ff` (-1), NaN and +inf are not.
   - Ntl (`0x2f65340`; 26): a non-negative integer, or an array whose first
     element follows the unsigned rule. A negative integer is
     `invalid value {} for NtlPriv when visiting i64` (`0x43d029`, through
     `0x41fb020`). An empty array is `invalid length 0`; a second element is
     read and ignored (any value; `c1` there fails); with three or more
     elements the error is rmp_serde tag 4 with 2 after two elements are read.
     Floats, bools, str, bin, map and fixext are `invalid type` (Float,
     Bool, Str, Bytes, Map, NewtypeStruct).
   - Elsewhere: a scalar of the wrong type is `invalid type` (`0x44f07a`)
     with the serde `Unexpected` of its marker family (fixint and `cc`..`cf`
     Unsigned, negative fixint and `d0`..`d3` Signed, f32 widened); any other
     marker is rmp_serde tag 2 (type mismatch) without reading its data; a
     missing marker is tag 0 and cut-short data tag 1 (io `UnexpectedEof`,
     "failed to fill whole buffer", statics `0x64622f0` and `0x63f8470`).
   - nil is `None` only in the arms of 13, 26 and 37, which take it
     themselves (`0x2fda253`, `0x2fda711`, `0x2fda06d`) without a helper.

## Inferred

- Field 37 is a `Duration` read from f64 seconds and field 26 a newtype
  `Ntl`/`NtlPriv` over u64, from the names in the messages. Fields 13, 26 and
  37 are `Option`s, consistent with their MapOnly rule in the absent-fields
  packet.
- The two unsigned helpers pass different formatting functions for the `expected` argument
  (`0x15ebb90` for `0x14b7aa0`, `0x452a050` for `0x348e980`); only the
  `expected ...` text could differ. Not checked.

## Not recovered

The array-record (sequence) readers' handling of these fields, the defaults
#115 fills for absent 46, 50 and 55, the `expected ...` texts, and the other
46 Exchange child codecs.

## Implementation

- `node115_abci::state::state_scalars`: `EXCHANGE_SCALARS` (index, codec,
  option), `decode_scalar` and `read_scalars`. Errors print as the
  `detail` codes of `records.tsv`.
- `hl-node check-reachability <file>.rmp` now ends its summary with
  `scalars=N/12`, or `scalars=refused:<field>:<code>` for the first value
  #115 would refuse. It still exits 4: the other value codecs are not
  reconstructed.

## Evidence

- Change types: non-ui
- Proof of change: [verify.py](verify.py) authenticates the target, the
  twelve jump-table entries, the four GOT slots, the message templates and
  the two io error statics, reruns all 780 interpretations and requires
  [records.tsv](records.tsv) to equal them. Four controls are each caught:
  `setns` -> `sets` at `0x46f3d97` (Duration accepts negatives), the Ok tag
  at `0x34232b2` changed 9 -> 8, the key `prune_agent_idx` misspelt (no arm
  runs), and an edited records row.
- Interpreter additions in `emulate.py` (the shared tool lacks them): 32-bit
  `cvtsi2sd`, `cvtss2sd`, and the `andps`/`orps` block `0x3423163..0x3423191`
  (copysign with table `0x456510` and masks `0x4559c0`, `0x450180`, read from
  the image). memcmp/bcmp and four allocating error constructors (`0x3046740`,
  `0x14a9620`, `0x30466c0`, `0x41fb020`) are stubbed and record their
  arguments.
- Test results: `src/node115-abci/tests/state_scalars.rs` (4 tests: all 780
  records, a mutated-expectation control, codec differences, a whole named
  state file) and `src/hl-node/tests/abci_state_file.rs` (5 tests, one new).
  See [offline.log](offline.log).
- Runtime logs: [offline.log](offline.log). Only the reconstruction and its
  tests ran.

```sh
p=research/work-items/RE-012-i11358-state-file-scalars
python3 -B $p/verify.py
CARGO_TARGET_DIR=work/abci-target cargo +1.95.0 test --offline --locked --manifest-path src/node115-abci/Cargo.toml --test state_scalars
CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --test abci_state_file
sha256sum -c $p/MANIFEST.sha256
```

No registry window, normalization mask, denominator or gate change. Next
question: the same fields in the sequence readers (`0x2fe66b0`), then the
Time fields 15, 16 and 45.
