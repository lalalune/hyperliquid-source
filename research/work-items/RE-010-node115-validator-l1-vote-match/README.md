# RE-010 #3924 · ValidatorL1Vote entry across all three node #115 routers

Component `action-dispatch`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference revision `208762937ec5efdff23d765684e701c089b9d273`. Addresses are unrebased ELF virtual
addresses with exclusive ends. Only static reads, offline interpretation and locally compiled Rust were used.

## Question and result

Can one Rust implementation reproduce the frame, control flow, calls and tables of arm 21
(tag 0x9b) without masking the stack operands? The three entries now match outside the 15 object
relocations per function. There are zero raw matches, three relocation-qualified matches and zero
unmatched functions in this three-function sample.

| Copy | Complete FDE range | FDE record | Direct call | Wrapper call | Tables | Vote processor |
| --- | --- | --- | --- | --- | --- | --- |
| Central | 0x285c300..0x285c72f | 0xd62420 | 0x2bdc48d | 0x2c13877 | 0x5f7a1c, 0x5f7a38 | 0x2bef7b0 |
| Timed | 0x50a4f80..0x50a53af | 0xf4e7dc | 0x55fa389 | 0x5538697 | 0x919ce8, 0x919d04 | 0x54cbc70 |
| Recording | 0x50a53b0..0x50a57df | 0xf4e82c | 0x55fb459 | 0x5530fc7 | 0x919d20, 0x919d3c | 0x54cc2e0 |

[The earlier MIT probe](../RE-010-node115-validator-l1-vote-entry/README.md) produced a
0x1a8-byte frame and 18 differing bytes in each copy. [l1vote.rs](l1vote.rs) adapts that layout
and clone model. A separate free validation function lets ThinLTO reuse the stack space.
The result has the target's `sub rsp,0x148` at +0x0a and `lea rdi,[rsp+0xd0]` at +0x379.
This is a source hypothesis. The node's original module boundaries are unknown.
The probe uses a deep clone for the modeled outcome and an external vote processor contract.
The old failed candidate remains available as a negative control.

## Evidence

[census.py](census.py) compiles the same source twice, requires an entire 1,071-byte FUNC,
and reuses the prior observation code to check the two router paths and the complete set of
direct callers per entry. [offline.log](offline.log) records the build, FDE and corruption checks.
[bodies.bin](bodies.bin) stores the original unlinked object body once. [census.json](census.json)
retains all three target bodies, raw differing offsets, the earlier object and residuals, object
fields, destinations, tables and frame bytes. Only Rust symbol hash suffixes are elided in
section labels. No target bytes are used to build the candidate.

- Each raw body agrees at 1,013 of 1,071 positions. Outside the 60 bytes of actual RELA fields
  each agrees at 1,011 of 1,011 positions. The stack adjustments and all ten result-slot references are compared.
- Two PC32 fields address the validation and clone tables. The 14 table relocations resolve
  to the same instruction offsets as the target cells. Two PLT32 calls reach the outcome
  helper (0x2938c20 central, 0x510e650 otherwise) and the copy-specific vote processor.
  Eleven GOTPCREL calls reach memcpy, the token validator, allocation or allocation failure.
  The verifier checks the imported memcpy GLOB_DAT symbol, the three RELATIVE slots,
  and each operand's position and destination separately from the text comparison.
- CIE, complete CFA program and range agree without padding adjustments. There is no LSDA or
  personality on these entries. Each copy rejects 1,071 individual target code-byte flips,
  56 table-byte flips and a change to each of the CIE and CFA program.
- [62 interpreted scenarios](interpreted.log) agree across all three copies.
  [cases.rs](cases.rs) checks the Rust outcome, propagation of processor failure, cloned
  strings, flags, caller and whether the continuation ran. It uses valid Rust representatives
  for the outcome cases, including the interpreter's unused niche. It does not construct an
  invalid Rust enum. The token validator and processor are modeled at the test boundary.

### State checks in the dispatch crate

The [vote tracker replay](vote-tracker-record.log) checks 80 rows from 0x3691520.
At 0x3691c33..0x3691ee2 the tracker starts empty with fractions at +0x38/+0x40 and the
weight map at +0x48. The add stub only returns a flag. The Rust check in
`tests/vote_tracker_record_115.rs` now verifies both weight keys, the 0.25 signer fraction
and the empty round. Two additional controls remove a weight or substitute the second fraction.

The [governance entry replay](gov-propose-entry.log) covers 20 rows across three copies.
[The creator](gov-propose-creator.log) covers 55 rows at 0x3c348b0. A duplicate identifier
returns 0x112 before insertion at 0x3c34f43. In `tests/gov_propose_entry_115.rs` the duplicate
now starts with different text, so replacing the record on rejection is observable. All
rejections preserve the map. Successful creation adds one proposal with no votes.
[tests.log](tests.log) contains the focused output and dispatch suite totals.

## Reproduce

Run from the repository root with Python 3.14, NumPy 2.3.5, Capstone 5.0.7, pyelftools 0.33,
the locked offline harness dependencies and rustc 1.95.0. The probe uses edition 2021,
opt-level 3, overflow checks, 16 codegen units and ThinLTO. Exact flags and input hashes
are in the census. Use `--write` on the census only to regenerate its two outputs.

```sh
p=research/work-items/RE-010-node115-validator-l1-vote-match
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/census.py"
for item in validator-l1-vote-behaviour vote-tracker-record gov-propose-entry gov-propose-creator
do
    python3 -B "research/work-items/RE-010-node115-$item/verify.py"
done
export CARGO_TARGET_DIR="$PWD/work/build" CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=3 CARGO_PROFILE_DEV_DEBUG=0 RUST_TEST_THREADS=3
m=src/action-dispatch/Cargo.toml
cargo +1.95.0 test --offline --locked --manifest-path "$m" --test gov_propose_entry_115 --test vote_tracker_record_115
cargo +1.95.0 test --offline --locked --manifest-path "$m"
cargo +1.95.0 test --release --offline --locked --manifest-path "$m"
cargo +1.95.0 clippy --keep-going --all-targets --no-deps --offline --locked --manifest-path "$m" -- -D warnings
python3 -B -m unittest tests.test_action_entry_inventory_115
python3 -B research/work-items/RE-010-node115-action-entry-inventory/inventory.py --registry
```

## Limits

The registry writer is `python3 -B tools/register_census_delta.py "$p"`. The global catalogue
on the reference revision rejects existing overlapping data windows, including two at 0x63f3c50.
The comparisons above use the authenticated ELF directly. No gate changes are requested.
The names, payload types and source organization remain inferred. No independent build of the
three downstream processors, the external helpers, the full linked image, or the entire handler
inventory is established here. The next boundary for this arm is the 1,643-byte vote processor
in each copy.
