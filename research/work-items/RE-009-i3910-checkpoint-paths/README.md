# RE-009 #3910 · Checkpoint path collection

Storage, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree `7f27ca4a76`. Can a consuming skip followed by path projection
reproduce the checkpoint collector, its inner loop and both unwind drops?

## Evidence

ELF virtual addresses with exclusive ends. Two fresh builds gave identical
records. Each range has a decoded target FDE, a complete object STT_FUNC
and a full x86-64 instruction decode. Counts are bytes.

| Range | Compiler role | Equal before placement | Equal outside RELA | Placed |
| --- | --- | ---: | ---: | ---: |
| 0x3d5dab0..0x3d5dc96 | alloc from_iter_in_place | 446 | 442/442 | 486/486 |
| 0x37c1330..0x37c1473 | core Map::try_fold | 315 | 315/315 | 323/323 |
| 0x3d65110..0x3d6518b | alloc IntoIter drop, existing | 115 | 115/115 | 123/123 |
| 0x3d55c50..0x3d55cc8 | core destination guard drop, existing | 112 | 112/112 | 120/120 |

The [checkpoint caller](../RE-009-i11358-checkpoint-scan-callers/README.md)
at 0x38c51f0 calls 0x4468e30 at 0x38c5217. At 0x38c526a..0x38c5292 it
stores the buffer origin twice, capacity, end and count. The call at
0x38c529f passes that state to 0x3d5dab0. The collector passes the
allocation origin as both initial pointers to 0x37c1330 at 0x3d5daf5.

The caller selects insertion sort at 0x38c55f9 for short inputs and
stable driftsort via 0x64e9268 at 0x38c565a for counts of 21 and above.
The returned paths reach a directory predicate through 0x64e0928
loaded at 0x38c5498, called at 0x38c54e6. A true result reaches
0x1561530 at 0x38c550d. The verifier checks selected direct and GOT
edges against registered peer body hashes. Ordering direction, logging
and complete control flow of this caller remain outside the comparison.

At 0x37c1341 the count is loaded and reset. Zero branches to the copy
loop setup. For a positive count, 0x37c135b..0x37c1397 advances over
min(count minus one, remaining length) 32-byte rows, then releases
nonempty buffers in the skipped portion. Exhaustion exits without a copy.
The last skipped row has a separate check at 0x37c13ed..0x37c13f5.
Signed minimum takes the overflow branch after negation. Zero capacity
skips release. For remaining rows 0x37c1420 copies 24 bytes per 32
input bytes. No new string buffers are allocated there. The collector
derives the new capacity by dividing the original byte capacity by 24.
It calls realloc at 0x3d5dbc3 when a nonempty allocation needs resizing.
On unwind 0x3d5dc6c releases the source, while 0x3d5dc81 and 0x3d5dc89
release the partial destination guard then the source.

## Implementation and comparison

[probe.rs](probe.rs) tests the inference that the caller consumes
`Vec<(String, u64)>`, skips the retained prefix and moves each remaining
path into a vector. This agrees with the [scan producer](../RE-009-i3910-home-scan/README.md)
and [prior branch recovery](../RE-015-evm-prune-policy-115/README.md).
Signed minimum is consistent with an Option niche, outside ordinary
String capacities. Original names and application-level reachability
remain uncertain.

[census.json](census.json) retains unplaced bytes, field positions,
symbol names, FDEs, CIEs, exception bytes, xrefs and a four-unit negative.
[bodies.bin](bodies.bin) holds only the first two compiler bodies after
placement. Each field is a zero four-byte object operand with addend
minus four. The verifier checks direct calls or RIP-relative GOT uses,
then inserts destination plus addend minus field VA. Symbol roles choose
the two compiled drops, fold and three allocator slots. Dynamic
relocations and registered body hashes check the allocator destinations.
The ELF jump relocation selects the unwind PLT stub. No other code
bytes change. FDE initial PC, CIE displacement and LSDA are resolved
separately. CFI agrees with four extra trailing DW_CFA_nop bytes only
in the object source-iterator drop. The collector personality slot
resolves to 0x5cad7b0. Its 28 LSDA bytes match, including the cleanup
ranges. Four units instead produce 478 code bytes and 44 LSDA bytes.
All four comparisons reject shifted entries, truncations, a bit flip in
each byte and each destination shifted by one. A shifted LSDA also fails.

## Reproduce

From the repository root, Linux x86-64, Rust 1.95.0 (59807616e),
LLVM 22.1.2, GNU ar 2.42, Python 3.12.3, pyelftools 0.33 and Capstone
5.0.7. [build.sh](build.sh) uses the existing checkpoint-scan manifest
and lock for tikv-jemallocator 0.6.0. Static library, ThinLTO, opt-level
3, checked overflow, three codegen units and a four-unit control.
No captured executable or probe runs.

```sh
p=research/work-items/RE-009-i3910-checkpoint-paths
for i in a b; do
    bash "$p/build.sh" work/paths16$i
    python3 -B "$p/census.py" work/paths16$i >work/paths16$i.log
    cmp work/paths16$i.log "$p/offline.log"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Generation uses `python3 -B "$p/census.py" work/paths16a --write`,
then `python3 -B "$p/census.py" work/paths16a --register` and
`make catalogue`. See [offline.log](offline.log).

## Limits

Two sysroot dependency windows allocated to storage, 809 bytes. No
first-party credit, repeated drop credit or gate change. The allocation
routines' internals, global link layout, other monomorphizations and
component denominator remain open. Next compare the full 0x38c51f0 caller,
including the three formatting operands at 0x38c535e..0x38c53b4.
