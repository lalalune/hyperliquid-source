# RE-010 · GovPropose supply deduction

Action dispatch and handlers, #3924, arm 49. Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The regression was isolated on `f2bd21a2f044f4d49fd3755f5ce176d5fab9e075`.
The module checks use `671424bec88f163e4cdd26634be53fa47bcc53d9` plus
this change. Both bases have the same three affected source files.

Does a zero proposal base imply a diagnostic? The
[entry replay](../RE-010-node115-gov-propose-entry/README.md) supplies
the result of slot 0x64e5bc8. The [iterator analysis](../RE-010-node115-proposal-exclusion-iterator/README.md)
tracks the exclusions through 0x3c48381. This check follows the original
indirect call on each route and distinguishes three separate floors.

## Observations

[The offline replay](replay.py) checks the three 1,154-byte FDEs at
0x2484830, 0x59daa80 and 0x59daf10. Slot 0x64e5bc8 resolves to
0x3c47b60..0x3c484ee. Names below are inferred from the existing projection.

| Site | Behavior |
| --- | --- |
| 0x3c47daf, 0x3c47db2 | The first two map values subtract with a silent floor at zero. |
| 0x3c48304, 0x3c4837e, 0x3c48381 | A carry when accumulating exclusions returns 0xc3. The subtraction of their total floors silently. |
| 0x3c48385..0x3c483b2 | Token 1 adds 0x246139ca8000 to a separate output. Overflow rejects before the deduction. |
| 0x3c483d7..0x3c4840a | On the native path the byte at staking +0x88 enables the word at +0x90. A borrow clears the result and calls through slot 0x64e4ea8 with kind 0 and Location 0x6487478. Equality skips the call. |
| 0x3c48428..0x3c48430 | The resulting word goes to +0x30, the deduction to +0x38 and success tag 0x1a2 to +0. The creator receives the former at proposal +0x50. |

The relative relocation resolves the report to 0x4524e40. The Location
resolves to `l1/src/qtys/impl_wei.rs` line 6, column 1.
Of 78 reports per copy, 52 precede a creator call and 26 precede a
0x158 title rejection. None precedes a supply rejection.
[governance.rs](../../../src/action-dispatch/src/governance.rs) invokes
[the optional hook](../../../src/action-dispatch/src/selection.rs)
once on that last borrow. It is silent by default. The existing
`ProposalSupply` boundary takes the effective deduction, zero if disabled.

## Evidence

Change types: non-ui

Test results: [Regression and module logs](tests.log). Python 3.14.10, Rust and Cargo 1.95.0, Linux x86-64. The [Rust test](../../../src/action-dispatch/tests/gov_propose_entry_115.rs) runs the 219 [rows](cases.tsv) through admission and checks the report count, rejections, proposal insertion and quorum derived from the observed creator input.

Proof of change: Before the fix, enabled deduction 1 from zero yielded zero reports where the node gave one. All three copies now agree with the Rust test. Changing the target's final branch to report equality changes 45 cases. Inverting the earlier floor changes 82. The remaining controls change the token-1 threshold, enable condition and supply result offset.

Runtime logs: [Offline output](offline.log) records the FDE hashes, outcomes and five single-byte corruption controls on a private interpreter copy. No captured code was executed.

```sh
u=research/work-items/RE-010-node115-proposal-supply-deduction
python3 -B "$u/replay.py" | diff - "$u/offline.log"
(cd "$u" && sha256sum -c MANIFEST.sha256)
m=src/action-dispatch/Cargo.toml
cargo +1.95.0 test --offline --locked --manifest-path "$m"
cargo +1.95.0 test --offline --locked --manifest-path "$m" --release
cargo +1.95.0 clippy --offline --locked --manifest-path "$m" --all-targets --no-deps -- -D warnings
```

## Limits

The interpreter reads the pinned image with `tools/x86_115.py`.
The token maps use single leaves and the metadata tree is empty.
The two fixed keys reach an address-lookup stub. The per-key token lookup
then runs in the target. The staking-balance stub gives three zero amounts
and a maximal fourth word. The default replay assumes an initialized guard
at 0x64fd9a8. A second central run starts with its ELF value 3 and stubs
the initializer. Both give the same rows. Growth, string allocation and
copy, vector release, unused error disposal, reporting and creation use
stubs. The event word is zero. The title length is either 1 or 101.
This does not establish reporter internals, creator equivalence, the
behavior of arbitrary trees or reachability of synthetic balances.
The compiled handler bodies remain unmatched. No relocation mask,
registered byte count or acceptance gate changes here.
