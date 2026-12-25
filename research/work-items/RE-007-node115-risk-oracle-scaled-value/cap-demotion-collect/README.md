# RE-007 #3916 · Tree demotion during oracle cap staging

Linux x86-64 #115 artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Risk base dfb4a2a7cd6a1042d107bac8607f517443f44730. MIT replay.
Foundation rust-alloc evidence for the reverse of cap-promotion-collect.

## Reproduce

From repository root on Linux amd64 with Python 3.12.3 and rustc
1.95.0 (59807616e). Reuse both rows builds from cap-promotion-vector
or build them as follows with a populated offline Cargo cache.

    set -e
    q=research/work-items/RE-001-node115-alt-l1map-rows
    d=research/work-items/RE-007-node115-risk-oracle-scaled-value/cap-demotion-collect
    for n in 1 2; do
        b="$PWD/work/i3916/rows$n"
        CARGO_NET_OFFLINE=true python3 -B "$q/rebuild.py" --build "$b"
        bash "$d/replay.sh" "$b" "work/i3916/tree$n" >"work/i3916/tree$n.txt"
        cmp "work/i3916/tree$n.txt" "$d/offline.txt"
    done
    python3 -B -m unittest tests.test_node115_alt_l1map_rows
    (cd "$d" && sha256sum -c MANIFEST.sha256)

## Evidence

Change types: non-ui

Test results: Two locked release builds with ThinLTO, overflow checks
and 16 codegen units matched all 222 original windows. Both new logs
are identical. Five rows unit tests passed. Only reconstructed Rust
executes with synthetic inputs.

Proof of change: Both cap inserts test signed negation overflow on the
map tag and unsigned length below 32 at +24. The branch skips demotion
unless both hold. At each +201 call the callee is the full .eh_frame
interval below. All coordinates are ELF VAs.

| Insert | Collector | Before | After | Witness | dying_next |
|---|---|---:|---:|---|---|
| 0x2dbefa0 | [0x2383800,0x2383a81) | 590 | 641 | 0x234ef20 | 0x2447830 |
| 0x4dd3d10 | [0x5b716c0,0x5b71941) | 593 | 641 | 0x5b77ca0 | 0x51da3a0 |

Runtime logs: [offline.txt](offline.txt) retains original tag and length
checks, call bytes, compiled body hash, full predictions, LSDA and
relocation records, differing offsets and fixture totals.

## Implementation and comparison

The RE-001 rows probe uses a Tagged layout stand-in. Extract function
9 and verify every relocation and LSDA against the prior record.
Use the same compiled object against two distinct sibling FDEs to
derive symbol bindings. The two insert calls at +326 and +758
independently select the same dying_next as each respective sibling.
All five uses in each collector agree, including cleanup. Place all
14 fields per collector using symbol or GOT slot minus field VA minus
four. No masks. Swapping the iterator or reserve helper between
siblings fails. Shifting each remaining shared binding by eight
also fails, for 14 rejected trials in total.

The executable fixture checks stage_cap on initial trees of size 0
through 32, forward and reverse insertion, every gap and occupied key,
alternating prior clears and values, and both clear and present writes.
It compares the returned prior state and all entries to a sorted vector.
4,096 cases demote and 260 retain tree form. A vacant insert starting
at 31 stays small even though the result has 32 rows. This checks
static expectations against the reconstruction only.

## Results and limitations

Controller candidates to replace node115-alt-l1map-rows-2383800
and -5b716c0. Gain 99 equal positions with no new coverage. The
938-byte iterator targets already have catalogue comparisons. No
private type, whole-ELF or full gate claim. Next trace reserve and the
cleanup panic slot through the demotion error branches.
