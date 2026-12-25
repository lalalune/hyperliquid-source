# RE-009 · #3923 · Spot clearing in named checkpoints

Can a Rust reader own Locus child 2 (`scl`) and regenerate the exact bytes
written by Linux x86-64 node #115? The target here is
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The component is `abci`. The result covers five constructed values.

The [typed core](../RE-009-node115-abci-typed-checkpoint/) originally
retained this child as an opaque slice. Its two synthetic frames use
stand-ins. The new [Rust module](../../../src/node115-abci/src/state/named_checkpoint_typed/spot_clearing/mod.rs)
owns all 14 fields, including [metadata](../../../src/node115-abci/src/state/named_checkpoint_typed/spot_clearing/metadata.rs)
and [outcomes](../../../src/node115-abci/src/state/named_checkpoint_typed/spot_clearing/outcomes.rs).
The five resulting values contain no opaque child or whole-input fallback.

## Reproduce

Use a checkout with the typed core and this module. The Linux test used
base `3ec973d625a1aced38545d4d46000651ed099323` and the upstream ABCI lock
from `e640d27065b6e198c0e5ab925b3a8ab660f7132f` to include the vendored
shlex dependency. No dependency was added by this module. The
[offline log](offline.log) records the exact Rust source hashes, lock
digest, tool versions, Python output and abbreviated Cargo output. The
vendored shlex crate produced five warnings. Tests used the unoptimized
test profile with debug information disabled and the host linker defaults.

Run these commands from the repository root on Linux x86-64 with Python
3.12, the repository Python helpers and Rust 1.95.0.

```sh
p=research/work-items/RE-009-node115-abci-spot-clearing-checkpoint
python3 -B "$p"/verify.py
rustfmt +1.95.0 --edition 2024 --check src/node115-abci/src/state/named_checkpoint_typed/spot_clearing/mod.rs
CARGO_BUILD_JOBS=1 CARGO_PROFILE_TEST_DEBUG=0 cargo +1.95.0 test --manifest-path src/node115-abci/Cargo.toml --locked --offline --lib state::named_checkpoint_typed::spot_clearing -- --test-threads=1
(cd "$p" && sha256sum --check MANIFEST.sha256)
```

`verify.py --write` regenerates only the nine data outputs. The checks
read and interpret ELF instructions offline. They never launch the
captured binary or access a live chain.

## Observations on #115

[Raw operands](operands.tsv) list ELF virtual addresses, corresponding file
offsets, bytes, enclosing half-open FDEs and direct call targets. The
[earlier field map](../RE-008-locus-scl-115/) identifies the reader arms.
Here the [replayer](verify.py) checks the actual calls on each complete
named value.

* The one-entry Exchange visitor at `0x2fd7260` reaches Locus at
  `0x332c430`. The call at `0x332cd98` gives `0x31b5450` the buffer
  `rsp+0xc70`. The success arm copies a 40-byte head followed by
  `0x5c8` bytes from `rsp+0xc98`. At the loop exit `0x332de6e`, the
  replay checks that all `0x5f0` bytes at `rsp+0x2810` still agree with
  the scratch object.
* The compact and expanded named writers at `0x5480950` and `0x5481900`
  both use Locus `+0x80`. Calls at `0x5480b5b` and `0x5481b0b` enter
  `0x5aefeb0` and emit a 14-member map. The first five calls for values
  follow separate key writes. The final nine helpers write their own keys.
  [Call traces](calls.tsv) give every reader and writer call, offset in
  the object and positions in the emitted child. Value ends are exclusive.
* The writer sends `token_to_genesis` at `+0x4f0` through
  `0x5af0133 → 0x4da94e0 → 0x52b0aa0`. The ring path multiplies a row
  index by three and shifts by five, giving 96-byte rows.
  `token_to_max_supply` at `+0x510` uses
  `0x5af0174 → 0x4da9cc0 → 0x52ece40`. The row shift is four, giving
  16-byte rows. Its FDE `[0x4da9cc0,0x4da9d9a)` is 218 bytes. Both
  call chains were observed for both layouts.
* A user daily volume row emits `a,c`. The exchange daily rows and the
  per-user `S` record emit `s,r`. The exchange case differs from the
  [earlier shared daily-map sketch](../RE-008-fam-a-order-decoders/state/l/src/spot_evm.rs).
  Zero volume members disappear. The same input array may therefore
  produce different records depending on its parent.
* Metadata contains a 21-member `outr` map. Its sequenced tables retain
  descending keys while ordinary maps sort. The settlement queues preserve
  duplicate elements. Both writers use a 16-byte token id as 32 lowercase
  hex digits preceded by `0x`. The `ta2` record writes `tes,trs` as
  text addresses and `tea,erc` as 20-byte bins.
* `eebl` is present even when nil. Within a non-nil value, a zero
  `n` disappears, and a missing or zero `m` is rejected. An omitted
  token annotation differs from a present empty map. Unsigned token
  decimal counts and signed EVM adjustments have distinct bounds.
* Each TokenInfo occupies `0x158` bytes. In a named record, the reader
  at `0x3176ce0` calls `0x451b4e0` at `0x3177568` for `frozen_users`.
  The writer at `0x5a28c40` passes the address at `+0x10` to `0x5ab08e0`.
  The dword comparison at `0x5ab0920` selects a set at `+0x18` when
  equal to one. The other observed branch writes `0xc0` at `0x5ab0962`.
  The replay checks the tag and emitted marker for each of the six
  token rows. Dropping this member from a named map restores an explicit
  nil on write. A Boolean value in its place is refused.

## Comparison and controls

[Inputs](values.py) are constructed independently from the Rust code.
[Replay rows](replay.tsv) preserve the two integration cases, including
their original positional input, canonical output and refused value.
The other inputs use `ordering()`, `mixed()` and `large()` in the same builder.

| Value | Input bytes | Named bytes | Main checks |
| --- | ---: | ---: | --- |
| [Populated](locus-populated-2.rmp) | 1,651 | 3,513 | All 14 members populated, three template roles, seven keyword types, five deployer actions, both contract decimal limits |
| [Alternate](locus-alternate-2.rmp) | 513 | 1,814 | Omitted and default fields, sparse balances and volumes, epoch and nil |
| [Ordering](order-and-bounds.rmp) | 693 | 1,652 | Descending sequences, repeated queue members, negative zero, NaN payload, upper and lower date limits |
| [Mixed options](mixed-options.rmp) | 630 | 1,965 | Adjacent nil and empty frozen sets, UTF-8 lengths, negative infinity and a present zero amount |
| [Large maps](large-maps.rmp) | 1,041 | 2,333 | Descending thirteen-key maps and sets, pre-epoch timestamp, largest positive limit |

Both #115 writers agreed on the exact bytes and boundaries on both
passes for all five values. The second pass reads each writer output
through all 14 map arms. All eight [Rust tests](../../../src/node115-abci/src/state/named_checkpoint_typed/spot_clearing/tests.rs)
passed. They check all 11,277 named bytes and all 11,277 proper prefixes,
trailing data, a changed owned value and duplicate sequenced keys on
write. The interpreter refused two top-level wrong types and 22 of
32 [mutations](controls.tsv). Both writers restored the other ten to
the original named bytes. The strict Rust path rejects a noncanonical
spelling on read or when its re-encoded bytes differ from the input.
The mutation offsets refer to the named child, starting at zero.

## Inference and limits

The mapping from offsets to Rust field types follows the observed
writer calls, accepted values and refusals. Field names expanded from
abbreviations are descriptive. No account economics or settlement
rules are inferred. The single-entry interpreter stops before outer
missing-field checks and reuses the live allocations in a constructed
writer frame. Other children use the core's stand-ins. The harness
models allocation, libc copies and comparisons, selected error creation
and initialized thread-local words. This packet additionally resolves
the cached memcpy import at `0x64df508` and supplies the synthetic FS
self pointer for `0x3000c87`. It restricts a single input including the
outer keys to 4 KiB so the input cannot overlap the access object.

This comparison uses no byte masks. It does not compare compiled Rust
functions, measure reproducible builds or close helper, vtable, relocation,
allocation, unwind or whole-ELF identity. Positional records, general
reader aliases, unobserved enum forms and native error messages are
outside the named API. Unknown record shapes fail closed. No authenticated
checkpoint, startup replay, state root or acceptance gate is claimed.
The next question is whether these decoded values reproduce the
`0x3bca370` capture streams before startup rewrites.
