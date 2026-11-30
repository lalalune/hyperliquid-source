# RE-008 follow-up: stateful profile conflicts and retired signer membership

- Component: staking / validator lifecycle, within the existing RE-008 map.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, 105,896,032 bytes.
- Target SHA-256: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source base: `5f8963a5b3e93f2afb4718d46bda33f05ea533ad`, which contains the
  earlier profile-before-duplicate correction.
- Bounded question: which active-profile and retained-signer conflicts reject
  registration or profile updates, in what order, and which selected lifecycle
  operations add the old signer to the retained membership view?
- Method: static ELF inspection and tests of independently authored Rust.
  No captured node/visor instructions were executed or emulated.

## Problem and resulting behavior

The base lifecycle model validates primitive fields but accepts profiles that
reuse another validator's IP or signing key, or cross the validator-address
and signing-address roles. It also forgets old signing keys when a signer
changes or a validator unregisters. The native wrapper at `0x3c3a700` performs
these stateful checks after primitive validation.

For example, register validator A with IP `8.8.8.1` and a distinct signer,
then register B with the same IP and a fresh signer. The base accepts both.
The corrected model rejects B with native tag `0x133` and preserves the
complete state. A successful signer change or unregistration also prevents
immediate reuse of the previous signer through the `0x134` guard.

The change adds three errors/native-tag constants, a shared state-aware
profile validator used by both registration and profile changes, and a
`retired_signers: BTreeSet<Address>` field. That field is explicitly a
**key-only projection** of native state `+0x1e8`, not its complete value type.
Both selected lifecycle writers update it. An existing cooldown fixture now
uses distinct signing keys for its two validators, preserving its original
cooldown question while satisfying the newly reconstructed conflict rule.

## Direct native observations

Addresses are ELF virtual addresses before runtime rebasing. The checker
authenticates the full artifact, checks FDE boundaries and decoded anchors,
checks instruction alignment by decoding from each enclosing FDE's start,
and retains selected original windows. FDE coverage alone does not establish
semantics; the operand comparisons, branches, calls, and data references do.

After resolving the caller's private-IP exemption and checking primitive
profile validity, the wrapper visits active profiles in logical key order.
It skips the row whose full 20-byte validator key equals the acting validator.
Within each remaining row, it checks:

| Condition | Native tag | Decisive sites |
| --- | --- | --- |
| Proposed signer equals the other validator address | `0x137` | `0x3c3ab6d` / `0x3c3ab77` |
| Other signer equals the acting validator address | `0x137` | `0x3c3abb5` / `0x3c3abbb` |
| Proposed IP equals the other profile's IP | `0x133` | `0x3c3abc1` / `0x3c3abc5` |
| Proposed signer equals the other profile's signer | `0x134` | `0x3c3abcb..0x3c3ac0a` |

Only after every active row passes does the wrapper look up the proposed
signer in state `+0x1e8` (`0x3c3ac11..0x3c3adbc`). A hit returns `0x134`.
The private-IP exemption does not bypass any of these stateful checks.

This is one ordered pass with several checks per row. A lower-key IP conflict
can precede a higher-key signer/address conflict. Separate global passes by
error class would change the result. [Order provenance](order-provenance.md)
records the native search, indexed insertion, and forward tree/ring traversal
that support ascending full 20-byte key order under the valid sorted-map
premise. The Rust `BTreeMap<Address, _>` preserves that order.

### Registry identity and selected writers

The `retired_signers` name is independently bound to native state `+0x1e8`:
the serialization caller passes that field at `0x3d31163` / `0x3d31172`,
and its callee references the 15-byte literal at `0x7ba078` through
`0x3d32c1e` / `0x3d32c25`. The membership guard itself does not inspect the
stored history key or originating validator.

The existing [unregistration packet](../../RE-010-node115-validator-unregister-source/README.md)
and [owned source projection](../../../../src/node115-validator-unregister/lib.rs)
already recover the downstream writer at `0x3c36ba0`: it records the captured
signer in state `+0x180` and inserts/replaces state `+0x1e8[signer]` with
`(last_history_key, validator)`. The present field projects membership in the
second collection; it does not replace that fuller unregistration model.

Two selected lifecycle paths call the writer:

- Unregistration calls it at `0x3c3e77b` after removing the selected validator.
- Profile change first validates the candidate at `0x3c3e884`, then inserts
  the accepted profile at `0x3c3e9bc`. The full 20-byte comparison at
  `0x3c3e9fc..0x3c3ea31` skips retirement when the signer is unchanged.
  Inequality passes the old signer to the writer at `0x3c3ea49`.

Consequently, IP-only changes do not retire a signer, and rejected operations
do not update the membership view. Neither selected path removes retired
membership. This does not imply that reservations are permanent: history
payloads, epoch processing, and external pruning are outside this projection.
State imported from another owner must include its current retired membership.

## Evidence and regression design

`verify.py`, `evidence.json`, and `native-disassembly.txt` retain the decisive
native facts, selected-window denominator, and in-memory corruption controls.
The controls exercise semantic checks without relying on a whole-file digest
failure to reject the altered input.

`src/node115-staking/tests/profile_conflicts.rs` uses APIs already present on
the source base and numeric native error tags, so the same fixture can build
and demonstrate behavioral failures before the fix. Conflict and retirement
states are constructed through lifecycle operations. Rejected calls compare
the entire cloned state, including retirement membership on the fixed model.
The suite includes competing errors across sorted rows and keys differing
only in their final byte. The retained logs show exact outcomes and commands.

| Check | Observed result |
| --- | --- |
| Identical new fixture on the source base | 5 pass, 11 behavioral failures; exit `101` |
| Entire fixed staking crate | 44 pass: 20 unit, 2 prior integration, 6 precedence, 16 conflict tests |
| New static packet | 12 FDE extents, 90 instruction anchors, 19 windows / 9,268 bytes; all 16 corruption controls rejected |
| Original staking map tests | 4 pass |
| Earlier precedence and unregistration static packets | Pass, including their 3 and 29 corruption controls |
| Import and catalogue checks | Pass |

The selected native-byte count describes retained observations, not coverage
of a compiled Rust comparison or a component-completion denominator.

The earlier [profile-precedence packet](../profile-precedence/README.md) is
preserved as the evidence snapshot for its original source change. This
follow-up records the later source/test digests and combined validation.
It does not overwrite the earlier failures or relabel them as new runs.

## Reproduce

From the repository root, with pinned LFS artifacts materialized, Rust 1.95.0
and Capstone 5.0.7 available:

```sh
python3 -B research/work-items/RE-008-node115-staking-crate-map/profile-conflicts/verify.py
cargo test --offline --locked --manifest-path src/node115-staking/Cargo.toml --test profile_conflicts -- --test-threads=1
cargo test --offline --locked --manifest-path src/node115-staking/Cargo.toml -- --test-threads=1
python3 -B research/work-items/RE-008-node115-staking-crate-map/profile-precedence/verify.py
python3 -B research/work-items/RE-010-node115-validator-unregister-source/verify.py
python3 -B -m unittest discover -s tests -p test_node115_staking_crate_map.py -v
```

The original map test also needs the ignored FDE index (`make fde-index`).
To reproduce the new regression failures without changing the checkout:

```sh
baseline_dir=$(mktemp -d)
git archive 5f8963a5b3e93f2afb4718d46bda33f05ea533ad src rust-toolchain.toml | tar -x -C "$baseline_dir"
cp src/node115-staking/tests/profile_conflicts.rs "$baseline_dir/src/node115-staking/tests/"
(cd "$baseline_dir" && cargo test --offline --locked --manifest-path src/node115-staking/Cargo.toml --test profile_conflicts -- --test-threads=1)
```

The baseline command is expected to fail assertions, not compilation. Exact
tool versions, source hashes, test results, static checks, and repository-wide
validation limitations are retained under `checks/`.

## Scope, provenance, and remaining gaps

Androolloyd's public HLX work supplied the registration lead described in
the earlier packet's [pinned references](../profile-precedence/references.json).
That public snapshot concerns Mainnet 113 and does not state the collision
rules recovered here. These rules, their order, and retirement connections are
independent #115 findings. No HLX implementation, pseudocode, or document text
is imported.

The claim is stateful profile rejection and selected retirement-membership
updates in the existing lifecycle model, assuming valid logical collections,
successful allocation, and the other native action guards permitting the
operation. The native protected-validator guard at `0x3c3e959` can still
reject a signer change with `0x155` after profile validation; the current
model does not reconstruct that guard. It is a premise for accepted-change
retirement cases, not a new claimed capability.

Native collection layout, all conversion/constructor paths, result ABI,
history payloads and pruning, the full unregister write set, shared initial
self-delegation, and initial jail/default-state integration remain outside
this change. Static checks and Rust tests do not establish native runtime
equivalence or compiled-byte identity. No byte-coverage entry or component
completion gate is advanced.

The PR remains a draft. Full repository validation is incomplete: local GPG
key import and the synthetic offline-harness Bubblewrap setup hit environment
restrictions, and the prior full test run was interrupted. The unchanged
hosted workflow reported `action_required` with no jobs at the last check.
Those outcomes are recorded separately from the passing focused checks.
