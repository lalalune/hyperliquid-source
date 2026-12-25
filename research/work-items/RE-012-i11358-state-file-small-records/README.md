# RE-012 #11358: how #115 reads seven record and address fields of a state file

- Component ID: ABCI state (`src/node115-abci/src/state/state_records.rs`)
  and node runtime (`src/hl-node/src/abci_state_file.rs`), issue #11358,
  remaining-work step "Read a #115 state file into that structure".
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: observation for the interpreted outcomes listed in
  [`records.tsv`](records.tsv); inference where marked.
- Scope: the values #115's MessagePack map reader `0x2fd7260` accepts for
  `Exchange` fields 7, 27, 42, 44, 47, 51 and 54, what it stores, and the
  error it returns otherwise. Excluded: the Exchange sequence (array record)
  form, the `expected ...` text of errors, an Exchange field given twice, the
  rmp_serde depth budget, and byte identity of any function.

Follows [`RE-012-i11358-state-file-gas-auctions`](../RE-012-i11358-state-file-gas-auctions/README.md)
and reuses its one-entry-map harness. Static only: the target was not
executed. No #115 state file was used (a real one needs a paid dataset sync,
which is not authorized).

## Observed in the target

1. Jump table `0x655820` sends the fields to these arms; each calls one reader
   with `rdi = rsp+0xb38` and copies its result to frame slots.

   | Field | Arm | Reader | Slots |
   | --- | --- | --- | --- |
   | 7 `allowed_liquidators` | `0x2fd87a8` | `0x325ec80` | B-tree root, height, length at `+0x778` |
   | 27 `pvs` | `0x2fd7e05` | `0x31a1270` | `mptc +0x4a8`, `ptc +0x4a0` |
   | 42 `default_hip3_limits` | `0x2fd9331` | `0x30dc610` | four words `+0x2bd0`, `daily_px_range +0x158`, `max_n_users_with_positions +0x768` |
   | 44 `disabled_precompiles` | `0x2fd7f68` | `0x307b170` | B-tree at `+0x4d8` |
   | 47 `initial_usdc_evm_system_balance` | `0x2fd7c11` | `0x2f782f0` (name `Wei`) | `+0x68` |
   | 51 `hil` | `0x2fd9749` | `0x30b6530` | mode `+0xbb`, `half_life` tag `+0x118` and value `+0x760`, `max_slippage +0x288`, `max_n_depositors +0x490` |
   | 54 `pmi` | `0x2fd959e` | `0x2f3e830` (nil, else `0x32e36c0`) | flag `+0xbc`, 20 bytes `+0x840` |

2. Interpreting `0x2fd7260` on 1,812 encodings (455 accepted) gives:
   - `pvs`: `struct ParentVaultState with 2 elements` with fields `mptc` and
     `ptc`, both `UsdcNtl` newtypes (`0x2f59a60`, name at `0x7db4cd`) with the
     `Ntl` rule of the scalars packet. Both are required.
   - `default_hip3_limits`: `struct Hip3Limits with 6 elements`:
     `total_oi_cap2`, `oi_sz_cap_per_perp`, `max_transfer_ntl2`,
     `max_under_initial_margin_transfer_ntl2`, `daily_px_range`,
     `max_n_users_with_positions`. All are unsigned integers and required;
     `daily_px_range` is refused when zero.
   - `hil`: `struct Hip3BackstopLiquidatorParams with 4 elements`: `m`,
     `half_life`, `max_slippage`, `max_n_depositors`. `m` is an enum with the
     one-letter variants `e`, `x`, `d` (0, 1, 2; matcher `0x444ce60`), given as
     a name, as an unsigned index, or as a one-entry map from either to nil.
     `half_life` is nil or a Duration (a finite f64 that is not negative);
     `max_slippage` is any number, also negative, infinite or NaN;
     `max_n_depositors` is an unsigned integer. An empty map is accepted: `m`
     is then `d`, `half_life` absent, `max_slippage` 0.0 and
     `max_n_depositors` 1,000. An array may end after `half_life`.
   - `pmi` and the members of `allowed_liquidators` use address reader
     `0x32e36c0`: text with an optional `0x`, exactly 40 bytes, or 20 raw
     bytes, or an array of 20 integers up to 255. Blanks (space, tab, CR, LF)
     inside the 40 bytes are skipped, not refused: the missing digits become
     zero bytes at the end and an odd last digit is dropped, so `"0x"` plus 40
     blanks is the zero address. Every element of a longer array is read
     before `invalid length n`.
   - The members of `disabled_precompiles` use a different reader: the text
     must be 40 hex digits (no blanks; `Odd number of digits`, `Invalid string
     length`, `Invalid character {:?} at position {}`), and a 20-element array
     is checked element by element. For a longer array one more element is
     read: a u8 gives `invalid length 21`, but the error of an element that is
     not a u8 is dropped, so a 21-element array whose last element is, for
     example, nil or a str is accepted. If that element was a str the reader
     goes on inside it (`+left:1` in the records).
   - Both sets are `BTreeSet`s in address byte order; a repeated address is
     kept once. A str that is not UTF-8 is first tried as raw bytes, so 20
     such bytes are an address.
   - A str that is not UTF-8 in place of a struct is `Utf8Error` (rmp_serde
     tag 7), not `invalid type: string`. This also holds for the `BucketGuard`,
     `ErrDurGuard` and `GasAuction` fields of the two earlier packets.

## Inferred

- The variants, defaults and the 1,000 are `#[serde(default)]` of a
  serde-derived struct. What `m`'s letters, `mptc` and `ptc` stand for is not
  established.
- The blank skipping is what `impl_serde`'s hex text decoder does; the
  `disabled_precompiles` texts are those of `const-hex`. The Rust code here
  was written from the observed outcomes.

## Not recovered

The `expected ...` text of the errors, the Exchange sequence reader, the depth
budget of skipped nested values, and the 25 other Exchange child codecs.

## Implementation

- `node115_abci::state::state_records`: `Records`, `read_records`. `User` and
  `Address` are separate types because #115 reads them by different rules.
  A `disabled_precompiles` value that #115 accepts but leaves partly unread is
  refused with `desync:n`.
- Correction in `state_guards::decode` (used by the guard and gas auction
  fields): a str that is not UTF-8 is now `utf8:..` as in #115; it was
  reported as `invalid_type:str`. The earlier records had no such row.
- `hl-node check-reachability <file>.rmp` now ends its summary with
  `records=N/7` or `records=refused:<field>:<code>`. It still exits 4. It reads
  32 of the 58 Exchange values.

## Evidence

- Change types: non-ui
- Proof of change: [verify.py](verify.py) authenticates the target, the seven
  jump-table entries and reader calls, the 12 inner names and the error
  templates; reruns the 1,812 interpretations (walking the two B-trees the
  reader builds: parent links, edge numbers, node lengths, strict order) and
  requires [records.tsv](records.tsv) to equal them. Five controls are each
  caught: the field-51 Err test `cmp $2` -> `$1`, the key
  `default_hip3_limitS`, one byte of the `half_life` matcher, the variant `x`
  test `jne` -> `je`, and a records row with two limits swapped.
- Interpreter additions in [`emulate.py`](emulate.py): a bump allocator for
  `0x6355830`/`0x635a7a0`/`0x635de30`, memcpy, memmove and memset, `paddb` and
  `pminub` in `0x167a9c0`, and that function's CPU feature word fixed so that
  its byte loop, not its AVX2 routine, runs.
- Test results: `src/node115-abci/tests/state_records.rs` (5 tests, all 1,812
  records) and `src/hl-node/tests/abci_state_file.rs` (9 tests, one new). See
  [offline.log](offline.log).
- Runtime logs: [offline.log](offline.log). Only the reconstruction and its
  tests ran.

```sh
p=research/work-items/RE-012-i11358-state-file-small-records
python3 -B $p/verify.py
CARGO_TARGET_DIR=work/abci-target cargo +1.95.0 test --offline --locked --manifest-path src/node115-abci/Cargo.toml --test state_records --test state_guards --test state_gas_auctions --test state_scalars --test state_times
CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --test abci_state_file
sha256sum -c $p/MANIFEST.sha256
```

No registry window, normalization mask, denominator or gate change. Next
question: the address-keyed maps (fields 19, 21, 34, 40, 49) with the same
allocator model.
