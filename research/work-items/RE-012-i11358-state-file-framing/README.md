# RE-012 #11358: frame a #115 `abci_state` MessagePack file in `hl-node`

- Component ID: ABCI state (`src/node115-abci/src/state/state_file.rs`) and
  node runtime (`src/hl-node/src/abci_state_file.rs`), issue #11358,
  remaining-work step "Read a #115 state file into that structure".
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: observation for the listed bytes; inference where marked.
- Scope: the outer framing of a #115 state file: `AbciStateDe`, the 59-field
  `Exchange` record and its 16-field `Locus` record. Excluded: every child
  value codec, which fields #115 defaults when absent, the JSON state reader,
  and byte identity of any function.

Static reading only. The target was not run. No #115 state file was used:
the repository has none, and a real one would need a paid dataset sync, which
is not authorized. Tests use the writer fixture of
[`RE-009-node115-abci-closure/named-checkpoint`](../RE-009-node115-abci-closure/named-checkpoint/README.md)
and images built inside the tests.

## Observed in the target

1. All five copies of the Locus name matcher, FDEs `0x2a6d570..0x2a6d79e`,
   `0x2a6d7a0..0x2a6d9ce`, `0x3bd38a0..0x3bd3ace`, `0x3bd3ad0..0x3bd3cfe` and
   `0x5472fd0..0x54731fe` (558 bytes each), compare a key of length 3 with
   `ctx cls scl ftr ust chn pdl uaR blp qus ctr uac vlt hcm pmu msc` in that
   order and store its index 0..15 at `[rax+1]`. A key of any other length
   stores `0x10` (`mov cl, 0x10` before `cmp rdx, 3`), and a three-byte key
   that matches none stores `0x10 - 0` from `sete dl; mov cl, 0x10; sub cl, dl`.
   Index 16 is the ignored field.
2. The binary holds `struct Locus with 16 elements` five times,
   `struct Exchange with 59 elements` once and
   `struct AbciStateDe with 1 element` five times.
3. Both #115 checkpoint writers emit a 17-key Locus map whose last key is
   `aux`, an empty array (`0x5673860`, from the named-checkpoint packet). By
   (1), the reader sends `aux` to the ignored field: the written map has one
   key more than the record read back.
4. Already established and reused, not re-derived here: the root visitor
   (`0x3266520`, `0x3266718`, depth budget `0x20`, ignored-value reader
   `0x31d5e50`) in `src/node115-abci/src/state/restore.rs`; the Exchange
   matchers mapping 59 names and the second names `default_perp_dex_limits`
   and `hip3_isolated_only` to 0..58 and all else to 59
   ([`RE-010-node115-exchange-field-visitors`](../RE-010-node115-exchange-field-visitors/README.md));
   the field-to-root-slot join
   ([`RE-009-node115-checkpoint-to-root-slots`](../RE-009-node115-checkpoint-to-root-slots/README.md)).

## Inferred

- The map readers of Exchange and Locus are serde-derived (the matchers are
  derived, the length texts above are derive texts, and the JSON Exchange
  reader has the derive `missing field`/`duplicate field` sites `0x3efe856`
  and `0x3f0566f` recorded in `tools/abci_state_read115.py`). The reader
  therefore rejects a repeated field, also when one copy uses a second name,
  ignores unmatched keys, reads an array record in field order, and rejects an
  array shorter than the field count with the derive text.
- Unsigned integer keys select the field of that index, as the root visitor
  does for `exchange` (0x33e4c40). Not checked for Exchange or Locus.
- Each value is consumed with the ignored-value rules. The typed child
  decoders may count depth differently; that is not checked.

## Not recovered

Which absent fields #115 fills with a default (the reader lists them; `hl-node`
refuses any), what #115 does with an array record longer than its field
count, with bytes after the root value, or with a root array of more than one
element (the reader refuses or reports these), and every child value codec.
Locus `chn` is read only in the fixstr form the compact writer emits.

## Implementation

- `node115_abci::state::state_file::read_state_file` returns, for each of the
  58 Exchange fields and 16 Locus fields, the encoded bytes of its value, the
  keys sent to the ignored field, and the trailing byte count. It drives the
  existing `DecoderInput` root visitor; `restore.rs` gains three thin public
  wrappers (`take_ignored`, `enter`, `leave`) over its private depth and skip
  code.
- `hl-node check-reachability <file>`: when the argument is a regular file,
  #115's name rule picks the decoder (`.rmp`, any case, as
  `CheckpointFormat::from_resolution`). A MessagePack file is framed and the
  result printed, then the command exits 4 because the value codecs are not
  reconstructed and reachability was not checked. Other names exit 4 naming
  the missing JSON reader. A directory argument keeps the local checkpoint
  behaviour unchanged.

## Evidence

- Change types: non-ui
- Proof of change: [check.py](check.py) authenticates the target, checks the
  five matcher FDEs, the 16 names and returned indices, the default 16, the
  three length texts, and that the Rust tables equal these names and the
  Exchange record of the RE-010 harness (59 names, 2 second names). Four
  controls (one name byte, one returned index, the default, one length text)
  are each caught.
- Test results: 9 reader tests in `src/node115-abci/tests/state_file.rs`
  (fixture split into all 74 children with `aux` ignored, writer order, four
  chains, aliases, unknown keys, duplicates in both records and through an
  alias, array records and short arrays, root errors from the root visitor,
  all 1,234 proper prefixes rejected, one-bit key mutations, depth budget) and
  3 command tests in `src/hl-node/tests/abci_state_file.rs`. See
  [offline.log](offline.log).
- Runtime logs: [offline.log](offline.log). Only the reconstruction and its
  tests ran.

```sh
p=research/work-items/RE-012-i11358-state-file-framing
python3 -B $p/check.py
CARGO_TARGET_DIR=work/abci-target cargo +1.95.0 test --offline --locked --manifest-path src/node115-abci/Cargo.toml --test state_file
CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --test abci_state_file
(cd "$p/../../.." && sha256sum -c $p/MANIFEST.sha256)
```

No registry window, normalization mask, denominator or gate change. Next
question: which Exchange fields the map reader at `0x2fd7260` defaults when
absent (its per-field `missing field` sites), so that `hl-node` can accept a
file whose writer omitted them.
