# RE-009 #3923 ABCI history promotion on ring miss

Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 7364a206a2d872461bf88a067e802032a7f93de9. Independent MIT Rust in
src/node115-abci/src/apply_block_115.rs. Unchanged Cargo.lock and dependencies.

## Evidence

Change types: non-ui

ELF virtual addresses in target.log, with SHA-256 of complete decoded
FDE ranges. The two map writers have excerpted listings. See ring-write
for caller edges from 0x5a03fb8 and 0x5a04708. Unsigned length >=64
and a failed lookup at 0x4dd4758 or 0x4dcea48 select the conversions
0x515aa50 and 0x5164ac0. Each calls 0x5b72b30 then 0x4cc3740 on the
old rows. Both install the resulting tree before descending to insert
the requested key (tree-write). An existing key bypasses conversion.

The bulk loader tests the rightmost count at +0x1c2 against eleven
at 0x4cc3a15. Each full leaf takes eleven keys and the next becomes
a separator. Right-edge repair compares with five at 0x4cc3d33 and
passes exactly five minus the count to 0x4c90040 if short. Thus for
ordered unique old rows the final pair has occupancies 11-d and r+d,
where r = N mod 12 and d = max(0,5-r). Upper-level redistribution
moves whole subtrees. Height one holds at most twelve leaves.
The 77-leaf input bound is a conservative adapter limit inherited
from tree-write, not a target rejection. See tree-retention for
the post-insert highest fifty and edge repair.

## Reproduce

Run from repository root with the versions in checks.log.

    p=research/work-items/RE-009-i3923-apply-block-emulation-115/ring-promotion
    bash "$p/replay.sh"
    bash "$p/controls.sh"
    cargo test --offline --locked --manifest-path src/node115-abci/Cargo.toml
    (cd "$p" && sha256sum -c MANIFEST.sha256)

## Implementation and comparison

Proof of change: publish_ring_row declined all promotion misses unchanged.
The new publish_history_row accepts valid wrapped rings with 64..923
rows on misses and passes resulting leaf counts to the next publication.
The original ring-only interface retains its refusal contract.
The independent Rust 1.95 BTreeMap oracle bulk collects, inserts and
splits. Key comparison counts identify leaf boundaries (leaf-occupancy).
Compare every gap through size 155, then the first and last 62 gaps
at each size, including a second write to every retained tree.

Test results and runtime logs: checks.log. All 58,550 promotions and
58,550 subsequent writes agreed on descriptors, rows, occupancies,
cutoff and previous value. Also checked 860 ring hits and five unchanged
declines. Mutating the deficit or reducing the limit fails the comparison.

Static target only. No machine-code equivalence, masks, registry request
or gate change. Allocation failure, physical tree layout, full application
wiring and taller trees remain open. Next check conversion before lookup
for trees with fewer than 32 rows.
