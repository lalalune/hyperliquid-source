# RE-010 #3919 exchange — clamped perpetual rest through cancellation

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
MIT. Base 48ad76877afa790b39e7ae089ac1e45b0745b10f.

## Reproduce

From repository root with cached crates and the logged versions

    q=research/work-items/RE-010-node115-exchange-perp-rest-risk/clamped-slab
    bash "$q/check.sh" >work/clamp.log
    cmp work/clamp.log "$q/offline.log"
    cargo test --offline --locked --manifest-path src/exchange/Cargo.toml --test trading
    (cd "$q" && sha256sum -c MANIFEST.sha256)

Use argument before at base with the packet and refreshed lock. The initial
locked build failed because src/bridge/Cargo.toml already depends on
node115-staking. Running cargo metadata --offline --format-version 1
--manifest-path src/exchange/Cargo.toml added that single edge.

## Evidence

Change types: non-ui

Proof of change: At ELF VAs 0x23ee1e8 and 0x23ee1f8 independent stores
populate live and requested quantities. The 0x110-byte copy at 0x23ee996
feeds RSI at 0x23ee9ca. Its direct call to [0x23cd2d0](../../RE-006-book-slab-link-115/)
adds +0xe0 to the book total at 0x23cd2f5..0x23cd318 and preserves +0xe8.
The check splices insert.py into the prior cancel-release interpreter
before modelling a partial fill. It passes the copied bytes to the RE-006
interpreter for the full insert FDE with empty allocated slab, journal
and level, then passes the actual stored record and total back for
cancellation. The caller supplies side and price. Same helper assumptions
as cancel-release, including stubbed capacity and copies. No node execution.

Runtime logs: before.log and offline.log contain FDE bounds, hashes,
instruction bytes, Fixture inputs with fill size, then inserted total,
live, original and cancel-release outputs. Rust uses the existing margin
reservation, Book insertion, optional opposing fill and exchange cancel.
The new exchange continuation checks the live opposite price, excludes
matching and writes requested size through the owner-checked record.
Book errors leave the preceding reservation outstanding.

Test results: 72/108 discrepancies before, 0/108 after in each profile
and each ledger map. Live 25, requested 25/26/91, filled 0/12/24, both
sides, two DEXs, three ledger states. Both mutations diverge. Trading
regression passed 23/23. No byte matching, masks, registry or gate claim.
This omits priority insertion, event delivery, fill settlement and global
counts. Next trace the post-insert account increment into the admission cap.
