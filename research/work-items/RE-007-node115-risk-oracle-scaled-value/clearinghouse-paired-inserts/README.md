# RE-007 #3916 · Clearinghouse companion map inserts and tree collectors

Risk caller evidence for foundation windows, Linux x86-64 node #115
artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 9a6826dd3782646612f9e2d9fdbc5e3238a9c061. MIT static replay.

## Reproduce

Repository root, Python 3.12.3, Capstone 5.0.7 and rustc 1.95.0
(59807616e). Reuse the two saved build pairs from cap-insert-link and
cap-demotion-collect or regenerate using the two rebuild.py commands.
Both use locked offline Cargo, release ThinLTO and 16 codegen units.

    set -e
    p=research/work-items/RE-007-node115-risk-oracle-scaled-value
    d=$p/clearinghouse-paired-inserts
    q=research/work-items/RE-001-node115-alt-l1map
    w="$PWD/work/i3916"
    for n in 1 2; do
        b="$w/compiled"
        if [ "$n" = 2 ]; then b="${b}2"; fi
        CARGO_NET_OFFLINE=true python3 -B "$q-insert/rebuild.py" --build "$b"
        CARGO_NET_OFFLINE=true python3 -B "$q-rows/rebuild.py" --build "$w/rows$n"
        python3 -B "$p/cap-insert-link/link.py" "$b" "$w/regenerated$n.bin" >"$w/search$n"
        cmp "$w/search$n" "$p/cap-insert-link/offline.txt"
        cmp "$w/regenerated$n.bin" "$p/cap-insert-link/linked.bin"
        python3 -B "$d/paired.py" "$b" "$w/rows$n" "$w/search$n" >"$w/pair$n"
        cmp "$w/pair$n" "$d/offline.txt"
    done
    python3 -B -m unittest tests.test_node115_alt_l1map_insert tests.test_node115_alt_l1map_rows
    (cd "$d" && sha256sum -c MANIFEST.sha256)

## Evidence

Change types: non-ui

Test results: Both saved build pairs reproduced prior searches and linked
bytes. New logs identical, 11 focused tests passed. No node execution.

Proof of change: Three 2,801-byte ELF FDEs at 0x2bf9e20, 0x54dda00
and 0x54de500 each reference relocated Rust Locations for
l1/src/spot_meta.rs lines 119 and 590 and
l1/src/dex_registry/clearinghouses.rs line 17. Calls at +0x51a
reach the first insert for the first caller and the second for both
others. The common +0x500 sequence clears edx and passes a stack
destination in rdi. This supports a clearinghouse association without
establishing the private value type or business meaning of zero.

Runtime logs: [offline.txt](offline.txt) contains caller hashes, Location
addresses, raw code and tables, all 112 symbol trials, mismatch offsets,
placed bytes and 24 rejected mutations.

## Implementation and comparison

| Existing window | ELF FDE, end excluded | Raw equal | Placed equal |
|---|---|---:|---:|
| node115-alt-l1map-insert-2dc1c50 | 0x2dc1c50..0x2dc20b9 | 1077 | 1129 |
| node115-alt-l1map-insert-4dd0660 | 0x4dd0660..0x4dd0ac9 | 1084 | 1129 |
| node115-alt-l1map-rows-234ef20 | 0x234ef20..0x234f1a1 | 590 | 641 |
| node115-alt-l1map-rows-5b77ca0 | 0x5b77ca0..0x5b77f21 | 593 | 641 |

Use the RE-001 u64_opt_u64 and Tagged layout probes. Reuse every
helper candidate from the original finite search, including failed
trials. Shared diagnostics, GOT and unwind bindings come from the
oracle inserts. Each symbol must satisfy every use. The 13 disjoint
fields allow factoring 60,480 combinations into 56 trials per insert.
Only one survives per insert. Their +201 calls select the collectors.
Use the corresponding oracle collector's bindings for all 14 collector
fields, requiring the iterator to agree with both insert sites.
Place slot or destination minus field VA minus four. No final masks.
Check both exception tables. Flip five insert bits separately per body
and shift each of seven collector bindings separately by eight.

## Results and limitations

Controller replacement candidates above gain 196 equal positions
within existing coverage. Earlier oracle packets used these companions
as witnesses. This cross-check is conditional on the shared bindings
and finite candidate sets. It cannot independently recover linker order.
No full gate, complete caller, or whole-ELF claim. Next trace the key
and tag producers before +0x500 and compare the success and error exits.
