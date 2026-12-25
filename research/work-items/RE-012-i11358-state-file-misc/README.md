# RE-012 #11358: how #115 reads `msc` (`ExchangeMisc`) of a state file

- Component ID: ABCI state (`src/node115-abci/src/state/state_misc.rs`) and
  node runtime (`src/hl-node/src/abci_state_file.rs`), issue #11358,
  remaining-work step "Read a #115 state file into that structure".
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: observation for the interpreted outcomes listed in
  [`records.tsv`](records.tsv).
- Scope: the values #115's MessagePack map reader `0x2fd7260` accepts for
  `Exchange` field 58, what it stores, and the error it returns otherwise.
  Excluded: the Exchange sequence (array record) form, the `expected ...` text
  of errors, the rmp_serde depth budget and byte identity of any function.

Follows [`RE-012-i11358-state-file-votes`](../RE-012-i11358-state-file-votes/README.md)
and reuses its harness. Static only: the target was not executed. No #115
state file was used (a real one needs a paid dataset sync, which is not
authorized).

[`RE-004-i3908-exchange-misc-decoder-115`](../RE-004-i3908-exchange-misc-decoder-115/README.md)
recovered the layout, the field types and the defaults from the reader
`0x31050e0` and compared 167 vectors. This packet relies on that layout. New
here are the way in through the state file and 5,460 values that vary one
element at a time.

## Observed in the target

1. Entry 58 of jump table `0x655820` is the arm `0x2fd8149`, which calls
   `0x31050e0` at `0x2fd8164` and stores 0xf8 bytes at frame `+0x3d88`.
2. The field order, types and defaults are those of the earlier packet:
   `uta` and `mou` are required, `sog` defaults to 10,512,000 / 3,000, `tce` to
   true, `mtpt` and `aci` to 1,000, `pmc` to 1970-01-01T00:00:00.
3. The earlier decoder `node115_assets::exchange_misc` differs on 372 of the
   5,460 values. For 78 of them #115 accepts what it refuses; for the others the
   two errors differ. It never accepts a value #115 refuses. In #115:
   - blanks (space, tab, CR, LF) inside the hex text of an address or a
     version are skipped, though they count in the length; the bytes left over
     stay zero;
   - a `str` that is not UTF-8 is an address if it has 20 bytes;
   - a `bin` is read element by element wherever a list, map, pair or struct is
     expected. An empty one is an empty list or map, and a non-empty one is
     refused at the first element that does not take a byte;
   - an extension where an address is expected is refused at its bytes, or at
     a negative type, not as a newtype struct;
   - all pairs of `uta` and `vpv` are read before repeated keys are refused.

## Not recovered

The `expected ...` text of the errors, the Exchange sequence reader and the
nine other Exchange child codecs.

## Implementation

- `node115_abci::state::state_misc`: `ExchangeMisc`, `read_misc`, written with
  the shared state-file rules. `node115_assets::exchange_misc` is unchanged.
- `hl-node check-reachability <file>.rmp` now prints `misc=1/1`, or
  `misc=refused:msc:<code>`. It still exits 4. It reads 49 of the 58 Exchange
  values.

## Evidence

- Change types: non-ui
- Proof of change: [verify.py](verify.py) authenticates the target, the
  jump-table entry and reader call, the inner names and the error templates;
  reruns the 5,460 interpretations (1,013 accepted), reads each accepted value
  back from the memory the reader built; and requires [records.tsv](records.tsv)
  to equal them. Six controls are each caught: the Err test of the arm, the key
  `msC`, the default `mtpt`, the sign test of a duration, and two changed records
  rows.
- Test results: `src/node115-abci/tests/state_misc.rs` (3 tests, all records)
  and `src/hl-node/tests/abci_state_file.rs` (one new test). See
  [offline.log](offline.log), which also lists the source mutations. The count
  of 372 comes from a one-off run of the earlier decoder on the same records
  (accepted values compared in full, errors by kind and value); that run is not
  part of the test suite.
- Runtime logs: [offline.log](offline.log). Only the reconstruction and its
  tests ran.

```sh
p=research/work-items/RE-012-i11358-state-file-misc
python3 -B $p/verify.py
CARGO_TARGET_DIR=work/abci-target cargo +1.95.0 test --offline --locked --manifest-path src/node115-abci/Cargo.toml --test state_misc --test state_trackers
CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --test abci_state_file
sha256sum -c $p/MANIFEST.sha256
```

Field 58 is also decoded by `named_checkpoint_typed`
(RE-009-node115-abci-named-checkpoint), which takes only the spelling of the
#115 writer. It takes none of the 1,013 values accepted here, which are the
arrays, aliases, defaults and other spellings of the reader.
`src/node115-abci/tests/state_named_writer.rs` checks that, and that this reader
takes the two complete writer files.

No registry window, normalization mask, denominator or gate change.
