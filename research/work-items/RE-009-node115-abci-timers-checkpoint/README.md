# RE-009 #3923 — named Exchange delay and priority records

This packet covers `node115-abci` on Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The source reference is `3ec973d625a1aced38545d4d46000651ed099323` plus the
named checkpoint core in `RE-009-node115-abci-typed-checkpoint`. The code
under `src/node115-abci/src/state/named_checkpoint_typed/timers.rs` and
`timers/` implements an owned, canonical MessagePack subset. Field keys,
output bytes and the dispatch below are observations. Expanded Rust names
are interpretations of those fields.

## Reproduce

Run from the repository root with the #115 artifact in place.

```sh
p=research/work-items/RE-009-node115-abci-timers-checkpoint
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p"/verify.py
CARGO_BUILD_JOBS=1 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 RUST_TEST_THREADS=1 \
    cargo +1.95.0 test --locked --offline --manifest-path src/node115-abci/Cargo.toml --lib named_checkpoint_typed::timers
```

`offline.log` records the Linux run, Python and rustc versions, source and
lock hashes, interpreter results and filtered Cargo test summary. The
isolated test copy used the supplied workspace lock with the local shlex
dependency resolved. Five vendor warnings appeared. No dependency edits
are part of this implementation. Use `--write` on the Python command only
to regenerate the four value files and three result tables from the
synthetic inputs. Normal verification compares all seven files exactly.
`action-inputs.tsv` is input data. There is no node invocation, private
fixture, signing, transaction submission or network operation.

## Reader and writers

All addresses are ELF virtual addresses. The single-member Exchange map
visitor at `0x2fd7260` selects an arm using signed offsets at `0x655820`.
The child writes to `rsp+0xb38`. For each accepted example the verifier
compares all bytes with the final copy in that frame. It checks the source
displacements independently against the checkpoint slot records, then
transfers those bytes and the reader heap to each named writer.

| Slot and key | Arm / direct call | Child FDE, end exclusive | Final copy / bytes | Compact / expanded source | Named child FDE |
| --- | --- | --- | --- | --- | --- |
| 41 `action_delayer` | `0x2fd89d5` / `0x2fd89f8` | `0x32ab7a0..0x32ae17a` | `+0x7c8` / 120 | `+0x40c0` / `+0x4c30` | `0x5675fc0..0x567601c` |
| 53 `pt` | `0x2fd7b80` / `0x2fd7b9b` | `0x32e15c0..0x32e36b3` | `+0x41e0` / 176 | `+0x3858` / `+0x43c8` | `0x5676590..0x5676b32` |

The packet uses the sibling typed verifier, the RE-012 reader models and
`tools/x86_115.py` for static interpretation. It checks the instruction
bytes for both arms and its additional hooks. The delayed vector reader
at `0x38a75c0` calls `0x31ed0f0` for a 328-byte row. Its register call
uses the memcpy import from `0x64df508`. The interpreter resolves that
slot before the load. It also models the high-lane move at `0x32e17f0`,
32-bit unsigned multiply at `0x5c46e43` and four thread-state operands
starting at `0x46fa0f6` with initialized synthetic thread storage. The
shared harness models allocation, libc and error exits. At writer entries
`0x5480950` and `0x5481900` it simulates unrelated child writes. Only the
real selected child's bytes after its key are compared. Both layouts must
agree. A second read and both second writes must reproduce that output.
No normalization mask applies to those comparisons.

## Wire observations and implementation

* Slot 41 emits `delayed_actions`, `user_to_n_delayed_actions`, `ldb`,
  `n_total_delayed_actions`, `max_n_delayed_actions` and `delay_scale`.
  The first three are arrays of key/value pairs. Schedule keys are ordered
  timestamps. The two address maps order by user. Queues retain row order
  and an empty bucket survives. Counts are separate unsigned words. The
  scale preserves f64 bits, including negative zero and a NaN payload.
  Each row has a user, an internally tagged action, a height/transaction
  index pair, a frontend flag, optional expiry and an externally tagged
  broadcaster. `Evm` holds bin32 and `Broadcaster` holds a user string.
* The row contains the 240-byte action at offset 16. The visitor at
  `0x3714e60` subtracts `0x86` from its first word and uses 20 on unsigned
  borrow. Its jump table begins at `0x79c1bc`. `actions.tsv` records
  each target-derived index, resident word, arm and emitted action bytes.
  Every single-action input is read inside the alternate queue with one
  timestamp. The verifier extracts the action between the invariant
  prefix and suffix, so embedded records may have their own `id` keys.
  The Rust implementation selects typed payloads by the emitted `type`.
  No resident offsets, source MessagePack buffers or interpreter data are
  needed by the Rust codec.
* Slot 53 emits `gpa`, `gpc`, `pgp`, `prp` and `mdb`. The first field
  distinguishes nil, a present empty vector and a vector of records
  `a,cw,pw`. The auction uses the existing GasAuction reader and writer.
  Optional `Ip` values have four integer octets here. A validator profile
  inside an action instead uses dotted IPv4 text under `Ip`. The paid
  map preserves insertion order, including descending test keys. Reader
  `0x3094130` distinguishes `w,u,C,P`. The first two accept nonnegative
  amounts and the latter two use signed i64. Each zero member is omitted
  independently. The rate parameters distinguish `d,D,r,b,a,A`. Four
  duration positions use the existing Seconds checks, two are optional.
  The `r` float can be negative. Letter names preserve the observed keys
  where their business meanings remain unresolved.

## Results and limits

`replay.tsv` contains both original inputs, emitted values and refused
markers per slot. The four individual value files are the named outputs.
`actions.tsv` covers 180 synthetic queued values spanning all 92 observed
outer action indices. `controls.tsv` contains 23 target refusals, seven
accepted inputs whose spellings change, two target-accepted cases outside
the local subset and four further accepted boundary cases. Rust tests
regenerate the canonical values and individual actions, check every proper
prefix of the four main values, reject trailing bytes, and exercise typed
mutations, duplicate keys, bad durations and nested action limits.
Acceptance in named mode includes exact byte comparison after encoding.

Nested variants remain partial. For example, the implemented global vote
operations are `b` and `k`, validator votes are `D,Q,E`, spot deployments
are `registerToken` and `enableQuoteToken`, and perpetual deployments are
`disableDex` and `haltTrading`. Outcome deployment covers
`changeOutcomeDescription`. Other named alternatives fail closed, including
the recorded global vote `d`. A multisig payload may contain one
non-multisig action. Priority bids under the order grouping key `p` include
100,000,000 and reject 100,000,001. Price/size text uses nonnegative
scaled integers with eight decimal places, trimmed on output. Fractional
values are restricted locally to less than 100,000,000 whole units.
The target also accepts the larger fractional example in `controls.tsv`.
Whole values must scale below i64::MAX. The exact decimal acceptance
rule outside this tested subset remains open.

This is a wire comparison with synthetic inputs. It does not establish
the full deserialization language, transaction validity, delay execution,
startup rewrites or a state root. No two-build binary comparison,
whole-ELF closure or progress gate is claimed. The next question is how
the raw field visitors reduce these same decoded values before startup.
