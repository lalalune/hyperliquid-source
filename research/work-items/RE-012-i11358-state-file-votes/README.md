# RE-012 #11358: how #115 reads the priority and signature trackers of a state file

- Component ID: ABCI state (`src/node115-abci/src/state/state_votes.rs`) and
  node runtime (`src/hl-node/src/abci_state_file.rs`), issue #11358,
  remaining-work step "Read a #115 state file into that structure".
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: observation for the interpreted outcomes listed in
  [`records.tsv`](records.tsv); inference where marked.
- Scope: the values #115's MessagePack map reader `0x2fd7260` accepts for
  `Exchange` fields 53, 56 and 57, what it stores, and the error it returns
  otherwise. Excluded: the Exchange sequence (array record) form, the
  `expected ...` text of errors, the rmp_serde depth budget, the hash values
  and table layout of the indexed map, and byte identity of any function.

Follows [`RE-012-i11358-state-file-accounts`](../RE-012-i11358-state-file-accounts/README.md)
and reuses its harness. Static only: the target was not executed. No #115
state file was used (a real one needs a paid dataset sync, which is not
authorized).

## Observed in the target

1. Jump table `0x655820` sends the fields to these arms.

   | Field | Arm | Reader | Stored at |
   | --- | --- | --- | --- |
   | 53 `pt` | `0x2fd7b80` | `0x32e15c0` | `+0x41e0`, 0xb0 bytes |
   | 56 `lhvt` | `0x2fd7c6b` | `0x32fd620` | `+0x2d80`, 0xb8 bytes |
   | 57 `advt` | `0x2fd925a` | `0x33b2a30` | `+0x2e38`, 0xb8 bytes |

2. Field 53 is `struct PriorityTracker { gpa, gpc, pgp, prp, mdb }`. A map may
   leave out any of them; an array has to have `gpa`.
   - `gpa`: nil or a list of `struct GossipPriorityGasAuction { a, cw, pw }`,
     where `a` is the gas auction record of the earlier packet and `cw` and
     `pw` are nil or an `Ip`. An `Ip` is the one-variant enum
     `{ "Ip": [a, b, c, d] }`; a `bin` payload longer than four bytes is
     accepted and the rest ignored, a longer array is refused.
   - `gpc`: `struct GossipPriorityParams { gm }`, an integer, 5 when `gpc` is left
     out (`0x32e2706`, `0x32e2c86`).
   - `pgp`: only an array of `[address, { w, u, C, P }]` pairs, in file order,
     no repeated address. Each amount is 0 when left out.
   - `prp`: `struct PriorityRateDelayParams { d, D, r, b, a, A }`. The last
     three may be left out. When `prp` is left out #115 stores
     `d` = 0.01, `D` = 0.4, `r` = 0.0008 (`0x454ca0`, `0x453700`), `b` and `A`
     nil and `a` false.
   - `mdb`: an amount, 0 when left out.

3. Fields 56 and 57 are both `struct HashSignatureTracker { tracker, qrs,
   highest_quorum_height, htm, adu, h }`, `qrs` also `quorum_l1_hashes`. `htm`
   and `h` may be left out.
   - `tracker`: `{ name, hsc: { q, i }, i }`, all required; the inner `i` is a
     map from a height to `{ qst, vts }`.
   - `qst` is an enum: `Q` (0) with a 32-byte hash or `N` (1) without a
     payload.
   - `vts` is a map from a 32-byte hash to `{ vks, hvs }`: signatures by
     32-byte key and by address.
   - A signature is `{ r, s, v }`. `r` and `s` are 256-bit numbers, written as
     1 to 64 hex digits (an optional `0x` is not counted) or 1 to 32 bytes, most
     significant first; they are stored least significant byte first. `v` is
     one byte.
   - `qrs`: a list of `[height, struct HashHardQuorum { h, a, b }]`; `a` is also
     `hot_user_to_signature`, `b` `hard_voter_to_signature` and `h` `l1_hash`
     (matcher `0x2feef80`).
   - `htm`: a map from a height to `{ t }`, a time. `adu`: a duration. `h`:
     `{ q, l }`, a flag and an optional 32-byte hash.
   - The maps are accepted as a MessagePack map or an array of pairs, sorted by
     key, and checked for repeated keys at the end.

4. The two readers gave the same outcome for all 979 values they were both
   given.

## Inferred

- What `pt`, `cw`, `pw`, `gm`, `mdb`, `hsc`, `adu` and the other short names
  stand for is not established. `lhvt` and `advt` have no long name in the
  file reader.

## Not recovered

The `expected ...` text of the errors, the Exchange sequence reader and the 10
other Exchange child codecs.

## Implementation

- `node115_abci::state::state_votes`: `Votes`, `read_votes`.
- `HashSignatureTracker::root_input` gives the input of the existing root
  reducer `abci_hash::signature_tracker` (root slots 56 and 57). That these are
  the values #115 hashes for a whole state is not tested against the target.
- The address reader of `state_records.rs` now reads any fixed size
  (`read_fixed`, `hex_into`); its records are unchanged.
- `hl-node check-reachability <file>.rmp` now ends its summary with
  `votes=N/3` or `votes=refused:<field>:<code>`. It still exits 4. It reads
  48 of the 58 Exchange values.

## Evidence

- Change types: non-ui
- Proof of change: [verify.py](verify.py) authenticates the target, the three
  jump-table entries and reader calls, the inner names and the error
  templates; reruns the 15,755 interpretations (4,184 accepted), reads each
  accepted value back from the memory the reader built; and requires
  [records.tsv](records.tsv) to equal them. Six controls are each caught: the
  default `gm`, the key `lhvT`, the field number of
  `hot_user_to_signature`, the variant number of `N`, and two changed records
  rows.
- Harness additions, all in `verify.py`: seven more instructions with an `fs`
  prefix, two more `psllq xmm0, 0x38`, and the register form of `movhlps` at
  `0x32e17f0`, which `tools/x86_115.py` decodes as a load. As in the accounts
  packet the hash keys are fixed, so hash slots differ from a real run.
- Test results: `src/node115-abci/tests/state_votes.rs` (3 tests, all
  records) and `src/hl-node/tests/abci_state_file.rs` (one new test). See
  [offline.log](offline.log), which also lists the source mutations.
- Runtime logs: [offline.log](offline.log). Only the reconstruction and its
  tests ran.

```sh
p=research/work-items/RE-012-i11358-state-file-votes
python3 -B $p/verify.py
CARGO_TARGET_DIR=work/abci-target cargo +1.95.0 test --offline --locked --manifest-path src/node115-abci/Cargo.toml --test state_votes --test state_accounts --test state_records
CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --test abci_state_file
sha256sum -c $p/MANIFEST.sha256
```

Fields 53, 56 and 57 are also decoded by `named_checkpoint_typed`
(RE-009-node115-abci-named-checkpoint), which takes only the spelling of the
#115 writer. It takes none of the 4,184 values accepted here, which are the
arrays, aliases, defaults and other spellings of the reader.
`src/node115-abci/tests/state_named_writer.rs` checks that, and that this reader
takes the two complete writer files.

No registry window, normalization mask, denominator or gate change.
