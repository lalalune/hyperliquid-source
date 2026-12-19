# RE-012 #11358: how #115 reads the three gas auction fields of a state file

- Component ID: ABCI state (`src/node115-abci/src/state/state_gas_auctions.rs`)
  and node runtime (`src/hl-node/src/abci_state_file.rs`), issue #11358,
  remaining-work step "Read a #115 state file into that structure".
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: observation for the interpreted outcomes listed in
  [`records.tsv`](records.tsv); inference where marked.
- Scope: the values #115's MessagePack map reader `0x2fd7260` accepts for
  `Exchange` fields 28 `register_token_gas_auction`, 29
  `perp_deploy_gas_auction` and 30 `spot_pair_deploy_gas_auction`, what it
  stores, and the error it returns otherwise. Excluded: the Exchange sequence
  (array record) readers, the `expected ...` text of errors, an Exchange field
  given twice, the rmp_serde depth budget, and byte identity of any function.

Follows [`RE-012-i11358-state-file-guards`](../RE-012-i11358-state-file-guards/README.md)
and reuses its one-entry-map harness and its `BucketGuard` reader model.
Static only: the target was not executed. No #115 state file was used (a real
one needs a paid dataset sync, which is not authorized).

## Observed in the target

1. Jump table `0x655820` sends the three fields to arms that read the value
   marker inline. Nil (`c0`) stores 2 (`None`) in the presence qword without a
   call; any other marker is put back and the `GasAuction` reader `0x3083660`
   is called with `rdi = rsp+0xb38`, `edx = 0`. Its result's first qword is 2
   for an error (`cmpq $0x2, %rdx` at `0x2fda4bf`), otherwise the
   `end_gas_wei` tag.

   | Field | Arm | Call | Presence qword (3 unset, 2 None) |
   | --- | --- | --- | --- |
   | 28 `register_token_gas_auction` | `0x2fd943e` | `0x2fda47c` | `rsp+0x80` |
   | 29 `perp_deploy_gas_auction` | `0x2fd9497` | `0x2fda5b2` | `+0x128` |
   | 30 `spot_pair_deploy_gas_auction` | `0x2fd8f4d` | `0x2fda2fa` | `+0x78` |

   The 0x40-byte result is copied to the field's slots (28: `+0xe0`/`+0x160`
   end value, `+0x748` bucket_millis, `+0x2ba0` last_bucket and ratio,
   `+0x1d70` start and token, `+0x1d80` min; 29 and 30 at `+4`/`+8`,
   `+0x10`/`+0x20` of those, see `FIELDS` in [`verify.py`](verify.py)).
   Result layout: `+0` end_gas_wei tag, `+8` end_gas_wei, `+0x10`
   bucket_millis, `+0x18` last_bucket, `+0x20` ratio, `+0x28` start_gas_wei,
   `+0x30` token, `+0x38` min_gas.
2. `0x3083660` is `struct GasAuction with 6 elements` (extent
   `0x3083660..0x30850a7` in `RE-001-node115-decoder-type-names`). Names at
   `0x793d4b`: `bucket_guard`, `start_gas_wei`, `end_gas_wei`, `token`,
   `initial_gas_to_last_auction_gas_ratio`, `min_gas`. Five `missing field`
   sites (`0x4325c4`; not for `end_gas_wei`) and one `duplicate field` site
   (`0x43351a`). Sequence path, one reader per element: `0x2f413a0`
   (`BucketGuard`), `0x2f782f0` (`Wei`), `0x45171f0`, `0x421b1a0`,
   `0x45a9070`, `0x2f782f0`. `0x2f782f0` is the newtype reader with name
   `Wei` (`0x7cab5e`, 3 bytes); its negative-integer error is
   `invalid value {} for WeiPriv when visiting i64` (`0x448f62`, formatted by
   `0x41fbc10`).
3. Interpreting `0x2fd7260` on 523 encodings for each field (1,569 runs: the
   65 encodings of the scalars packet and 458 `GasAuction` shapes) gives the
   same outcome for all three fields; 154 accepted each.
   - Struct forms and keys: as `BucketGuard` in the guards packet (map,
     array, or bin whose bytes are the elements; str and ext `invalid type`;
     str/bin names or unsigned-integer indices as keys, others ignored or
     `invalid type`; a repeated key is `duplicate field`; fewer array
     elements `invalid length n`; more is rmp_serde tag 4 with 6 after the
     six are read).
   - `bucket_guard`: the guards packet's `BucketGuard` value (nested errors
     such as `missing field last_bucket` come through). A bin byte is
     `invalid type` Unsigned, so no bin `GasAuction` is accepted (`c400` is
     `invalid length 0`, a cut bin body io `UnexpectedEof`).
   - `start_gas_wei`, `min_gas`: the scalars packet's `Ntl` rule (an integer
     that is not negative, or an array whose first element is one; a second
     element is read and ignored, a third is tag 4 with 2), but a negative
     integer is `... for WeiPriv ...`. A bin byte is the value.
   - `end_gas_wei`: nil is `None` (map value or array element); otherwise
     as `start_gas_wei`. Absent from a map it is `None`.
   - `token`: the unsigned rule (0 accepted, 2^64-1 accepted, negative
     `invalid value` Signed).
   - `initial_gas_to_last_auction_gas_ratio`: the unsigned rule and then not
     zero (`invalid value` Unsigned(0), or Signed(0) for `d000`), as
     `bucket_millis`.
   - After the map: `missing field` in the order `bucket_guard`,
     `start_gas_wei`, `token`, `initial_gas_to_last_auction_gas_ratio`,
     `min_gas`.

## Inferred

- `GasAuction` is `{ bucket_guard: BucketGuard, start_gas_wei: Wei,
  end_gas_wei: Option<Wei>, token: u64, initial_gas_to_last_auction_gas_ratio:
  NonZeroU64, min_gas: Wei }` with serde-derived visitors, and `Wei` a newtype
  like `Ntl` (`WeiPriv` inside). Fields 28 and 30 are `Option<GasAuction>`
  (MapOnly in the absent-fields packet); 29 is defaulted when absent.
- The result layout agrees with `GasAuction` in `src/exchange/src/begin_block.rs`
  (`RE-008-node115-begin-block-gas-auction-restart`): its `amount` (+0/+8) is
  `end_gas_wei`, `bucket` (+0x10/+0x18) `bucket_guard`, `multiplier` (+0x20)
  the ratio, `value` (+0x28) `start_gas_wei`, `fallback` (+0x38) `min_gas`,
  and `TokenGasAuction.token` (+0x30) `token`. That crate was not changed.

## Not recovered

The `expected ...` text of the errors, the Exchange sequence readers, the
depth budget of skipped nested values, and the other Exchange child codecs.

## Implementation

- `node115_abci::state::state_gas_auctions`: `decode_gas_auction`,
  `read_gas_auctions`, `gas_auction_code`. `GasAuction` implements the
  guards module's struct reader (`Guard`, `decode`, `read_u64`,
  `read_nonzero` made `pub(super)`); the `Wei` rule reuses the scalars
  module's `ntl` (made `pub(super)`). `GuardError` gains `WeiNegative`. No new
  dependency, no lockfile change.
- `hl-node check-reachability <file>.rmp` now ends its summary with
  `auctions=N/3` (nil counts as read) or `auctions=refused:<field>:<code>`.
  It still exits 4.

## Evidence

- Change types: non-ui
- Proof of change: [verify.py](verify.py) authenticates the target, the three
  jump-table entries, each arm's presence test and reader call, the Err test,
  the six sequence-path and four map-path calls of `0x3083660`, the names and
  the error templates; reruns all 1,569 interpretations and requires
  [records.tsv](records.tsv) to equal them. Five controls are each caught: the
  field-28 Err test `cmp $2` -> `$1`, the key `perp_deploy_gas_auctioN`, the
  `min_gas` matcher immediate (`min_` -> `oin_`) for field 30, a duplicate test
  `je` -> `jne` at `0x3083a34` for field 28, and an edited records row.
- Interpreter changes in [`emulate.py`](emulate.py): `0x3083660` is marked so
  the base harness does not test its result for tag 9 (its own Ok/Err branch
  decides), and the allocating `WeiPriv` formatter `0x41fbc10` is stubbed to
  record its i64 and return error tag 6. Everything else is the guards
  harness.
- Test results: `src/node115-abci/tests/state_gas_auctions.rs` (4 tests: all
  1,569 records, a mutated-expectation control, focused cases, a whole named
  state file) and `src/hl-node/tests/abci_state_file.rs` (8 tests, one new).
  Three source mutations of `state_gas_auctions.rs` (nil `end_gas_wei` not
  `None`, ratio read as a plain u64, negative `Wei` reported as `NtlPriv`)
  fail the record test with 12, 24 and 90 differing rows. The scalars, times
  and guards tests and packets still pass. See [offline.log](offline.log).
- Runtime logs: [offline.log](offline.log). Only the reconstruction and its
  tests ran.

```sh
p=research/work-items/RE-012-i11358-state-file-gas-auctions
python3 -B $p/verify.py
CARGO_TARGET_DIR=work/abci-target cargo +1.95.0 test --offline --locked --manifest-path src/node115-abci/Cargo.toml --test state_gas_auctions --test state_guards --test state_scalars --test state_times
CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --test abci_state_file
sha256sum -c $p/MANIFEST.sha256
```

No registry window, normalization mask, denominator or gate change. Next
question: the Exchange sequence reader `0x2fe66b0`, or the tracker fields.
