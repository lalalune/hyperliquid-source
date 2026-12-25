# RE-010 #3925 · Can both displaced vault rows still be updated?

Vaults, Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
MIT. Base 8cc81718ad55dcc4c174d871de51fcc4891d3d66.

## Evidence

Change types: non-ui

Proof of change: sparse-writer previously ended after one write with
synthetic cached hashes. sequence.py now indexes synthetic 20-byte keys
using the static result of [0x4717440,0x47175ab) with seeds 314159 and
271828. For every rotation a of 64 slots, two rows occupy each other's
homes a and a+16 modulo 64. The first 56 lanes starting at a contain
these entries and tombstones. The probe groups preceding each hit are
free of empty bytes. A third key starts at the first empty lane.

Runtime logs: sites.txt gives ELF VAs, FDE records and bytes including
the two writer calls within 0x44ae810. check.sh compares the three
sibling target.txt disassemblies including FDE ranges. Each first write
reaches both reverse-index stores 0x3edb924 and 0x3edb929 and reprobes
at 0x3ec8420. Both indices now occupy their home slots. Five more
alternating writes reach 0x3ee67b7 without entering 0x3ec8320. The
sequence uses both writers directly, independent of admission.

Test results: results.txt records tools and hashes. Debug and release
builds of src/node115-vault-weight-update each matched 384/384 static
snapshots including 320 occupied updates. Compare membership change,
320 context bytes, four 152-byte rows, all 592 table bytes and the
232-byte leaf after each call. All 3072 raw differences were in the
new row's padding at [116,120) and [148,152), restored to fill 173.
Changing the reverse entry for the first old key to index 1 immediately
after reserve caused a fourth row on the next write in all 64 controls.

## Reproduce from root with FDE index

    p=research/work-items/RE-001-i3925-vaults-membership
    q=$p/displaced-writes
    bash "$q/sites.sh" | diff "$q/sites.txt" -
    bash "$q/check.sh"
    for i in sparse-reserve sparse-writer resizing-writer; do bash "$p/$i/check.sh"; done

Default linker, offline Rust only. Static model reuses the sibling
comparison, copy and signed lane hooks. No claim of deletion history,
compiled identity, registry change or gate. Next compare the actual
0x44aed88 caller through the second aggregate write.
