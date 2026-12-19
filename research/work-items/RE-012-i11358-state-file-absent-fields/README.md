# RE-012 #11358: which #115 Exchange and Locus fields may be absent from a state file

- Component ID: ABCI state (`src/node115-abci/src/state/state_file.rs`) and
  node runtime (`src/hl-node/src/abci_state_file.rs`), issue #11358,
  remaining-work step "Read a #115 state file into that structure".
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: observation for the sites and indices listed; inference where
  marked.
- Scope: what the #115 readers of `Exchange` (59 fields) and `Locus` (16
  fields) do when a field is absent from a map record or an array record ends
  early. Excluded: the values the defaults construct, the child value codecs,
  an array longer than its field count, and byte identity of any function.

Follows [`RE-012-i11358-state-file-framing`](../RE-012-i11358-state-file-framing/README.md),
whose reader listed absent fields but could not say which #115 accepts. Static
reading only: the target was not run, and no #115 state file was used (the
repository has none; a real one needs a paid dataset sync, which is not
authorized).

## Observed in the target

1. Three serde message templates in the new `fmt` template encoding:
   `0x4325c4` `\x0fmissing field `\xc0\x01`\x00`, `0x43351a`
   `\x11duplicate field `\xc0\x01`\x00` and `0x44a7ff`
   `\x0finvalid length \xc0\x0b, expected \xc0\x00`.
2. Map readers. Every rip-relative `lea` of the first two templates in `.text`
   was grouped by FDE and bound to the field name stored just before it (a
   `lea` of the name, then its length as a qword immediate, e.g. `perp_dexs`
   at `0x2fda8a4`/`0x2fda8b3` before the template at `0x2fda8de`). Five FDEs
   have duplicate sites for exactly the 59 Exchange names: `0x1850600`,
   `0x1d7f620`, `0x2fd7260` (the MessagePack restore route, called from
   `0x32cb0dc`, see RE-017), `0x3efb050` (JSON) and `0x4827e70`. Each has 59
   duplicate and 37 missing sites, and the 37 names are the same in all five.
   Five FDEs have duplicate sites for exactly the 16 Locus names (`0x1ac8460`,
   `0x1f7e100`, `0x332c430`, `0x4112920`, `0x49abeb0`), each with 14 missing
   sites: every Locus field except `uaR` and `msc`.
3. Sequence readers. The third template is referenced by 11 small
   out-of-line `invalid_length` helpers (listed by `verify.py`). Each index
   setup (`mov esi, imm` or `xor esi, esi`, with the expected text as a &str in
   `rdx`; `edi`/`rsi` for the boxed-error helpers) was followed along its
   straight path, through unconditional jumps, to a helper call. Tail merging
   is real: in `0x2fc21d0`, index 1 is set at `0x2fc2397` and jumps to the
   index-0 call at `0x2fc2219`. The &str statics relocate to the record texts:
   `0x6464800` -> `0x457700` `struct Exchange with 59 elements` (32 bytes) and
   `0x6464530` -> `struct Locus with 16 elements`. Seven Exchange sequence
   readers (`0x185f330`, `0x199ce60`, `0x1f2bd40`, `0x2fe66b0`, `0x32caf70`,
   `0x40908e0`, `0x49da420`) each pass the same 42 indices: 0..28, 30, 31,
   33..35, 37..42, 56, 58. Six Locus sequence readers (the five map readers and
   `0x2fc21d0`) each pass 0..6, 8..14. Every helper call in these FDEs is
   reached by a bound setup, and no index repeats.
4. Joined per field:

   | Rule | Map record | Array record | Exchange fields | Locus fields |
   | --- | --- | --- | --- | --- |
   | Rejected | `missing field` | `invalid length` | 37 | 14 |
   | MapOnly | accepted | `invalid length` | 5: `scheduled_freeze_height`, `hlp_start_of_day_account_value`, `register_token_gas_auction`, `spot_pair_deploy_gas_auction`, `partial_liquidation_cooldown` | 0 |
   | Defaulted | accepted | accepted | 17: `perp_deploy_gas_auction`, `vtg`, `reserve_accumulators`, 43..55 (`hip3_stale_mark_px_guard` .. `pmn`), `advt` | 2: `uaR`, `msc` |

   [`records.tsv`](records.tsv) lists all 1,008 bound sites (map: kind,
   reader, site, name address, name; sequence: reader, setup, call, index).

## Inferred

- The readers are serde-derived. A field without a `missing field` site is
  filled when absent from a map. One that also has an `invalid length` site
  is an `Option` read as `None` through serde's missing-field deserializer
  (MapOnly); one without either is `#[serde(default)]` (Defaulted). This is
  consistent with RE-017: an absent `advt` (57) takes default constructor
  `0x3c31160`.
- Derived code checks absent fields after the map, in declaration order
  (= matcher index order), and returns the first error. So #115 reports the
  first Rejected field in field order, and Locus errors (read inside the
  Exchange map) come before any Exchange `missing field`.
- In a sequence the index passed is the field's own index: an array that ends
  before field `i` reads defaults up to the first non-Defaulted field `j >= i`
  and fails with `invalid length j`. The immediates equal field indices,
  which supports this.

## Not recovered

The values the 22 Exchange and 2 Locus defaults construct (beyond `advt`),
what #115 does with an array longer than its field count or bytes after the
root, and every child value codec.

## Implementation

- `node115_abci::state::state_file`: `Absent` (`Rejected`, `MapOnly`,
  `Defaulted`), `EXCHANGE_ABSENT` and `LOCUS_ABSENT`. A map record reports the
  first absent Rejected field as `missing field `name``; an array record
  reads up to its count and reports `invalid length j` at the first
  non-Defaulted field past the end. `StateFile::defaulted()` (was
  `missing()`) lists the absent fields that were accepted.
- `hl-node check-reachability <file>.rmp` frames files that omit only
  accepted fields and prints them as `defaulted=`; it reports #115's message
  for a rejected one. It still exits 4: the value codecs are not
  reconstructed.

## Evidence

- Change types: non-ui
- Proof of change: [verify.py](verify.py) authenticates the target and the
  three templates, re-derives the five Exchange and five Locus map readers,
  the 7 and 6 sequence readers and the 11 helpers from the whole `.text`,
  checks that all copies agree and that the Rust tables equal them, and
  regenerates [records.tsv](records.tsv) for comparison. Four controls are
  each caught: a Rust rule flipped (`perp_dexs` R->D), a name length changed
  at `0x2fda8b3`, a sequence index changed at `0x2fe96fc` (0x38 -> 0x37), and
  the missing-field `lea` at `0x2fda8de` pointed at the duplicate template.
- Test results: `src/node115-abci/tests/state_file.rs` (13 tests: each of the
  59 Exchange and 16 Locus fields omitted alone, all 22 accepted Exchange
  fields omitted together, first-error order, Locus before Exchange, every
  Exchange array length 1..58 against the table, Locus arrays of 15, 7 and 6)
  and `src/hl-node/tests/abci_state_file.rs` (4 tests, one new: renamed
  `vtg`/`uaR` keys are defaulted, a renamed `pvs` is `missing field `pvs``).
  See [offline.log](offline.log).
- Runtime logs: [offline.log](offline.log). Only the reconstruction and its
  tests ran.

```sh
p=research/work-items/RE-012-i11358-state-file-absent-fields
python3 -B $p/verify.py
CARGO_TARGET_DIR=work/abci-target cargo +1.95.0 test --offline --locked --manifest-path src/node115-abci/Cargo.toml --test state_file
CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --test abci_state_file
sha256sum -c $p/MANIFEST.sha256
```

No registry window, normalization mask, denominator or gate change. Next
question: the child codecs, one at a time, starting with the scalar Exchange
fields whose readers the RE-010/RE-017 packets already name.
