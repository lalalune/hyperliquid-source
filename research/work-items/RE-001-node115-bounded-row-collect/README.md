# RE-001 #3929 · Bounded row reference collector

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base f9c2f9dc7a. Foundation allocation, rust-alloc. All addresses are ELF VAs.
Does the 32-byte row collector accept a count of exactly 10,000?

## Evidence

The empty S3 row [0x5b9ebf0, 0x5b9ed82) corresponds to FDE 0x13c4898.
The calls at 0x55bf758 and 0x55c0858 occur at +0x848 in the FDEs
starting at 0x55bef10 and 0x55c0010. Both pass the address of the
stack slot at +0x10 as the third iterator word. Both compare the
returned status in that slot to 0x1a2 at call +20.

At 0x5b9ec11 and 0x5b9ecb5 the collector compares the unsigned qword
at +24 with 10,001. The first branch uses jb to start allocation,
the second uses jae to leave the loop. A count of 10,000 passes.
Each success adds a reference and advances 32 bytes. The empty vector
has capacity zero and pointer eight. Initial allocation is 32 bytes.
On the first failing item, the collector drops a prior non-0x1a2
status via 0x5630000 and writes tag 0x158. The +8 store of the row
address does not establish a live error payload. In the drop function,
0x158 falls between 0xef and 0x15f, and after subtracting 0xf0 exceeds
0x19. The branch at 0x563004a returns via 0x56301ba without a payload
drop. See the earlier [row analysis](../RE-009-quantities-ring-map-115/README.md).

## Implementation and results

[rows.rs](rows.rs) collects a fallible slice mapping into Result<Vec<_>, _>.
The generated error stand-in comes from the repository's
[asset-key probe](../RE-010-node115-asset-key-try-fold/keys.rs) with
tag 344 made a unit variant. Its other variants are layout controls.
The local drop is 233 bytes vs 842 and receives no credit. The
semantic names of the row, count and error are inferences.

One complete alloc symbol, zero raw-equal bodies, one relocation-qualified.
375/402 bytes agree raw and 370/370 outside eight four-byte PLT32
and GOTPCREL fields. The 28-byte LSDA at 0x3fa70c matches exactly.
[records.json](records.json) lists all compiler relocations, target
destinations, differences and hashes. Both drop edges, reserve at
0x5963a10, three GOT addends and both unwind calls are checked.
The verifier rejects truncation, an opcode flip, LSDA corruption and
eight separate displacement flips. A second build changing > to >=
differs only at +0x25 and +0xc9. This rejects 10,000, while 9,999,
10,001 and u64::MAX give unchanged decisions. [offline.log](offline.log)
retains the comparison. Writing the success condition first in an
earlier probe produced 416 bytes with a different branch layout.

## Reproduce

From the repository root on Linux AMD64 with rustc 1.95.0 (59807616e),
Python 3.12, pyelftools 0.33 and Capstone 5.0.7. The genesis lock
provides tikv-jemallocator. ThinLTO, 16 units, overflow checks on.
Only saved compiler objects are read. Neither capture nor probe executes.

```sh
set -eu
p=research/work-items/RE-001-node115-bounded-row-collect
(cd "$p" && sha256sum -c MANIFEST.sha256)
for out in work/bounded-row-a work/bounded-row-b; do
    python3 -B "$p/replay.py" --check "$out" >"$out.log"
    diff -u "$p/offline.log" "$out.log"
done
```

Initial capture used --record then --register and make catalogue.
The caller bodies, complete drop dispatch and its data tables, reserve,
allocator implementation, CFI and linkage remain open. No gate change.
Next trace the validation preceding the calls to identify the row type.
