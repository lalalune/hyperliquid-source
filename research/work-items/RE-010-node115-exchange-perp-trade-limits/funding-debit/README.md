# RE-010 #3919 exchange resting capacity from a funding snapshot

Linux x86-64 #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
MIT. Base 8bd1e7c35b5d7e5695f07a2f22007a9074a56395.

## Reproduce

From root using cached dependencies and the logged compiler versions

    q=research/work-items/RE-010-node115-exchange-perp-trade-limits/funding-debit
    bash "$q/check.sh" > work/debit.log
    cmp work/debit.log "$q/offline.log"
    (cd "$q" && sha256sum -c MANIFEST.sha256)

Use the same packet with argument before at base for before.log. Only
static interpretation and offline Rust run. The parent compare.rs is
specialized in work/ with two empty registry defaults for current types
and the secondary user supplied exclusively through funding.

## Evidence

Change types: non-ui

Proof of change: ELF VA 0x447fe90 uses one clearinghouse +0xa8 map for
the cap and available balance. The parent Replay.probe lays out this
map with aggregate at user +0x48 and one optional asset. The call at
0x4480c14 reaches 0x4483920 via slot 0x64e8b38 after the closing-size
guard at 0x4480c04. In case zero the selected value 1200000 reduces
the tier limit by 24. The debit is 300000 + 80000 - 90000, consuming
58 lots at leverage 10 and oracle 50000. The old Rust result 220 420
becomes 196 362. perp_trade_limits.rs now selects the complete user
as in funding settlement. Duplicate conflicting snapshots are excluded.

Test results: 14/38 pair mismatches before and 0/38 after per profile,
including matching, privileged, absent user, absent asset, both sides,
equal and one beyond the close boundary and unsigned saturation.
Five one-byte mutations change the target pairs. 23 trading tests pass
per profile. The parent fixture field order applies, with RAX RDX outputs.

Runtime logs: before.log and offline.log contain tool and input hashes,
FDE ranges, checked call edges, instruction bytes and raw rows. Trailing
whitespace and test timing are stripped. Parent interpreter assumptions
apply. No masks, compiled identity, full helper closure, registration or
gate claimed. Next verify writes after the resting decision.
