# RE-008 #3928 · Which signer weights survive both history reads?

Staking, Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 4f4953eb5968caa1dec3ce648f840472799b9a66. Independent MIT Rust in
src/node115-staking/src/snapshot/membership.rs, tests/proposer_stakes.rs.
Before this change retained jail sets could be queried but could not be
combined with published stake rows (before.log).

## Replay

From project root with Python 3.12, Capstone 5.0.7, rustc 1.95.0
(59807616e) and existing Cargo.lock. Run make fde-index if absent.

```sh
r=research/work-items/RE-008-staking-restore-3c374e0/proposer-stakes
bash "$r/replay.sh"
for flag in '' --release; do
cargo test --offline --locked --manifest-path src/node115-staking/Cargo.toml --test proposer_stakes --test jail_predecessor --test fork_captures --test jailed_history --test restore_membership --test live_membership --test register_validator_emulation_115 $flag
done
```

## Observations

static.log records five complete linear FDE decodes, ELF VAs, body hashes,
bytes (.text offset VA minus 4096), and two unique RELATIVE slot bindings.
0x595cb41 saves RCX. Both 0x595cb67 and 0x595cbb5 use that round,
first for jailed keys then for weights. Each failure branches to
0x595cbfd. See ../jail-predecessor and RE-008-node115-consensus-identity-batch-9
for the independent bases. The caller retains the first payload in RBX.
0x595ccfb collects via 0x5b7fca0, whose initial and repeated calls to
0x543ec80 skip equal 20-byte keys (0x543ed99..0x543edc9). 0x4dc0200
rebuilds the survivors. This preserves zero weights.

The extra set at +0x70 is cloned if nonempty and receives jail keys
through 0x51d84e0. As established by RE-008-proposer-selection-115/PROOF.md,
this union counts even keys outside the surviving map. The two addition
paths at 0x595d440 and 0x595d546 saturate on carry. 0x595d586 skips
division on zero size and reaches zero at 0x595e16b. Otherwise 0x595d58e
subtracts 1000 with floor zero, followed by unsigned division by union
size at 0x595d5a7 or 0x595d5ae.

## Results and limits

Ten instruction mutations rejected. tests.log records 16 passes per
profile including independent anchor activation, both misses, all jailed,
empty union, last-byte key distinction, threshold neighbors and overflow.
compare.log records 32,000 independent model comparisons against the MIT
proposer prepare function (hash in log). Both four-key sets vary over all
subsets, with three stake keys independently weighted 0, 999, 1000, 1001
or u64::MAX. Checked survivor keys and original values, union, saturated
total and deduction. Only the Rust models ran. No binary masks, compiled
match, new registration or gate claimed. Repository checks during this
assignment hit an unrelated perp_trade_limits.rs digest and stale
research/catalogue/components.json.

The caller supplies published signer history, distinct from the captured
owner stake rows. No live profile substitution. Assumes valid ordered
snapshots and successful allocation and container operations. Diagnostic
effects, error scratch bytes, scheduling and native ABI remain outside
this model. Next trace the publication of owner-derived weights into
the validator-set history consumed by 0x595e5c0.
