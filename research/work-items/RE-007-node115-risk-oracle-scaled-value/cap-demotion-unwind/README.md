# RE-007 #3916 · Oracle cap demotion exception routes

Risk, Linux x86-64 node #115, artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 24816b450982b40df6af51d4f283c945edd4e691. Static MIT replay.

## Reproduce

Repository root, Python 3.12.3, Capstone 5.0.7, rustc 1.95.0
(59807616e). Reuse the two locked ThinLTO builds from cap-demotion-collect
or regenerate with the first command inside the loop.

    set -e
    q=research/work-items/RE-001-node115-alt-l1map-rows
    d=research/work-items/RE-007-node115-risk-oracle-scaled-value/cap-demotion-unwind
    for i in 1 2; do
        b="$PWD/work/i3916/rows$i"
        CARGO_NET_OFFLINE=true python3 -B "$q/rebuild.py" --build "$b"
        python3 -B "$d/unwind.py" "$b" >"work/i3916/unw$i"
        cmp "$d/offline.txt" "work/i3916/unw$i"
    done
    (cd "$d" && sha256sum -c MANIFEST.sha256)

## Evidence

Change types: non-ui

Test results: Both saved builds yielded identical logs. All 14 single-bit
changes to LSDA landing pad fields changed the decoded routes.

Proof of change: The preceding cap-demotion-collect comparison established
the insert xrefs and LSDA bytes. Decode those tables against instruction
boundaries and resolve both reserve chains from the same Rust builds.
ELF virtual addresses below are FDE starts.

| Collector | reserve | finish_grow | dying_next |
|---|---|---|---|
| 0x2383800 | 0x231e050 | 0x231dc90 | 0x2447830 |
| 0x5b716c0 | 0x5963a10 | 0x5963650 | 0x51da3a0 |

Runtime logs: [offline.txt](offline.txt) gives relative offsets, raw calls,
cleanup instructions, action fields, slots, diagnostics and helper comparisons.

## Implementation and comparison

For each 641-byte collector compare the rows Tagged stand-in with all
14 four-byte relocation fields resolved separately. Each 142-byte reserve
and 233-byte grow helper compares outside three and four four-byte relocation
fields respectively. Unplaced helper equal counts are 130, 217 and 132,
221 in table order. Existing foundation placements receive no new credit.

At +19 and +122 the same iterator length at +64 supplies capacity and
required length. The allocation bound is floor(i64::MAX/24). Stable input
therefore skips the unsigned above branch at +188. The emitted fallback
passes zero length, alignment 8 and stride 24. Both reserve error edges
reach handle_error via slot 0x64df498.

| Call offset | Landing offset | Observed path |
|---|---|---|
| 52 | 592 | drain original iterator, resume at 630 |
| 278 | 510 | drain working copy, test capacity at 547 |
| 374 | 505 | skip drain, test capacity |
| 442 | 462 | drain saved copy, test capacity |
| 484, 534, 614 | 499, 586, 635 | action 1, indirect cleanup panic |

Nonzero capacity frees capacity times 24 bytes at +572 before resume
at +581. All three secondary pads call through 0x64df4c0 to 0x1680cab.
Its 36-byte diagnostic at 0x46e9bd and next slot 0x64e1f28 resolving
to 0x1680e40 are checked directly.

## Results and limitations

These are static routes conditional on unwinding. No allocator failure,
personality execution, private type identity or full gate claim. Next
check the companion map inserts feeding the two sibling collectors.
