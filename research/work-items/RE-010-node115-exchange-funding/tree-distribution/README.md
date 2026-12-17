# RE-010 #3919 Exchange funding distribution through internal sample keys

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working base b970c2ca648fd16c8733f29575d4285505383c24. MIT Rust and static probe.
Use the repository root and tool versions in offline.log

    p=research/work-items/RE-010-node115-exchange-funding/tree-distribution
    bash "$p/run.sh" >work/distribution.log
    diff -u "$p/offline.log" work/distribution.log
    (cd "$p" && sha256sum -c MANIFEST.sha256)

## Evidence

Change types: non-ui

Proof of change: the read/reset crate previously left ordering to its user.
distribute now finishes the shared rate map, releases temporary misses,
calls settlement and clears each row only on normal continuation. A read
fault prevents all callbacks. A settlement stop retains the current and
later rows without undoing earlier resets. The callback includes cleanup.

Follow ELF VA 0x2bdfbb8 from read-frontier through 0x2be01b4. The second
row replaces keys 0 through 2 with negative rates and writes positive zero
for absent key 3 before either invocation. At 0x2bdfda9 both halves move
to rsp+0x1f0. Check the release operands at 0x2bdfde2 and the entire moved
header at each 0x2bdfe9e call. The tree reset climbs parent pointers at
0x2be00f0 using the child ordinal at +0x168 and parent count at +0x16a.
On a separator the next descent starts at +0x178 plus ordinal times eight.
The separator itself is cleared at 0x2bdffa4 before the right subtree.
Probe.py supplies parent links absent from the read-only lookup fixture.

Test results: 27/27 cases in each Cargo profile match all callback indices,
rate bits and final lengths. The interpreter checks exact write order before
each callback and the whole modeled heap after reset against length-only
edits. Rust checks retained pointers and capacities and a separate overflow
stop. Three tests passed per profile. Changing the header source, right
child displacement or length offset fails three distinct checks.
The prior 18 cases replay unchanged except the recorded library digest.

Runtime logs: [offline.log](offline.log) includes selected bytes, FDEs,
slots, versions, hashes and full outputs. Inputs are tree height (7, 17 or
71 keys), first read count and interruption row (2 means success). Each
callback outputs its index and max(count,4) words in key order. Lengths
follow in tree key order then wrapped ring order. Key i has 1+i%3 copies
of (i+1) times 0.0001 or -0.001 respectively. The ring starts at 4 of 5.

The evaluator contracts compact insertion, allocator release, equal paired
counts and a settlement returning zero capacity or stopping at entry.
The direct rate helper runs in a separate static image. The shared map
is checked at its consumer boundary only. No native execution, ledger
equivalence, normalization, compiled registration or gate requested.
Next carry the overwritten values directly into the user payment helper
and verify the signed accumulator writes before an interrupted reset.
