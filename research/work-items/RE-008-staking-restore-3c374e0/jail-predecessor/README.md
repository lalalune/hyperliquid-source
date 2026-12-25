# RE-008 #3928 · Which retained jail set is visible after a fork?

Staking, Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 1d3bad4422bb8f6728e522755ba7ff2fca97531e. Independent MIT Rust
in src/node115-staking/src/snapshot/history.rs and tests/jail_predecessor.rs.

## Reproduce

From root with existing lockfile, rustc 1.95.0 (59807616e), Python 3.12
and Capstone 5.0.7. Use make fde-index if absent.

```sh
q=research/work-items/RE-008-staking-restore-3c374e0/jail-predecessor
python3 "$q/check.py" | diff - "$q/static.log"
for flag in '' --release; do
cargo test --offline --locked --manifest-path src/node115-staking/Cargo.toml --test jail_predecessor --test fork_captures --test jailed_history --test restore_membership --test live_membership --test register_validator_emulation_115 $flag
done
(cd research/work-items/RE-008-i3928-register-validator-emulation-115 && sha256sum -c MANIFEST.sha256)
```

## Evidence

static.log retains five full linear FDE decodes with hashes and bytes,
ELF VA minus 4096 in .text. The proposer at 0x595cb67 uses slot
0x64e8738 (RELA file 0x14fbe0, type 8) to query 0x595c3a0.
As in RE-008-node115-consensus-identity-batch-9 the +0x20 base feeds
a diagnostic. At 0x595c53c the actual jail base is +0x48 and the
collection is +0x28. Below saturated base + 2000 the cutoff is base.
At equality and above it is max(base, committed round - 200).
At 0x4dce7fa the 32-byte ring prefix includes equality on either
span (0x57f2b81, 0x57f2bef, 0x57f2c17). The tree arm uses 0x4d38fd0
with a separate equality path at 0x4d39043. Reverse iteration takes
the last qualifying value, via 0x595c5ac or 0x51f5470. Missing values
return 0x28 with the original query. An empty set still returns 0x2e.

## Result and limits

Before, no lookup on the captured sets (before.log). Now jailed_at shares
the stake predecessor logic with its own supplied anchor. Mapping the
fork-captures output to this provider is a logical projection assuming
unchanged round keys and sets. The native transfer between objects remains
unproven. No diagnostic effects, captured execution, masks, compiled byte
claim, new registration or gate. tests.log has 14 passes per profile
including physical seam, saturation, separate anchors and a cleaned fork
row followed by live jailing. Seven instruction mutations and one relocation
mutation rejected. Only the history.rs pin refreshed after registration
replay (replay.log). make verify on this base reported an unrelated
perp_trade_limits.rs digest mismatch. Next trace how the proposer combines
these sets with historical signer weights.
