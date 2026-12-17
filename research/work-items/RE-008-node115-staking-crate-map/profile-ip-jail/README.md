# RE-008 #3928 staking | Jail the current signer after an IP submission

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base 60c5e8533afde459ccc932d856ac7c463161ecdb plus accompanying changes.

## Evidence

Change types: non-ui
Proof of change: before.log uses the new flag method with only its signature
and forwarding wrapper added to the base. Both cases failed, including a
repeated IP that left the signer out of the jail set.
Runtime logs: offline.log contains linked ELF VAs, actual FDEs, selected
instruction bytes, call slots, tool versions and synthetic Rust tests.
Test results: 58/58 passed in suite.log. Inverting skip_jail broke both
tests in control.log. No captured execution.

## Reproduce from repository root

    q=research/work-items/RE-008-node115-staking-crate-map/profile-ip-jail
    bash "$q/replay.sh"
    bash "$q/control.sh"
    cargo test --offline --locked --manifest-path src/node115-staking/Cargo.toml

## Observations and model

0x3c3d4f4 and 0x3c3d53a save action +48 and +4d (hex) at stack +1e
and +35. The first selects the profile IP at 0x3c3e79f. Cooldown success
joins at 0x3c3e981 where r15 addresses the validated profile +3c signer.
Following insertion at 0x3c3e9bc only (1,0) calls 0x3c35a10 with rdx=r15
and zero at [rcx]. Retirement of a different previous signer comes later.

For the compact map, 0x3c35d28 looks up protected keys in state +d0.
Row +54/+64 supplies the 20 signer bytes. Equality leads to the owner's
guard via slot 0x64e7f00, shared with 0x3c3e959 (see sibling
protected-signer). False skips insertion without failing the profile.
Exhaustion or guard success reaches the +180 jail set. Zero at 0x3c35f61
skips the deadline map. With unique signers after validation this reduces
to checking the inserted owner in validator_lifecycle.rs.

18/18 combinations cross IP and signer omission, repetition and replacement
with both flag values. A separate case covers protected refusal, permission
and an atomic early rejection. Flagless APIs retain skip=true for compatibility.
Wire default, chain key hydration, invalid maps and compiled byte equivalence
remain open. No masks, helper closure or gate requested. Next trace registration
at 0x3c3f046.
