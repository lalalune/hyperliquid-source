# RE-007 #3916 · Vector collection during oracle cap ring promotion

Linux x86-64 #115 artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Risk base 158ed5dd0e4ef2f1df8177603f7dcb048aaea5ee. New replay MIT.
Foundation rust-alloc comparisons use their original licensed probes.
No captured code execution.

## Reproduce

From root with Python 3.12.3, rustc 1.95.0 (59807616e), Linux amd64
and cached locked Cargo dependencies. Both probes use release ThinLTO
and overflow checks. wo uses two codegen units and rows uses sixteen.
Only synthetic reconstruction fixtures execute in check.sh.

    set -e
    export CARGO_NET_OFFLINE=true
    q=research/work-items/RE-001-node115
    d=research/work-items/RE-007-node115-risk-oracle-scaled-value/cap-promotion-vector
    for n in 1 2; do
        RUSTFLAGS='-Csymbol-mangling-version=v0 -Csave-temps' cargo +1.95.0 build --manifest-path "$q-alloc-unit-split/Cargo.toml" --target-dir "$PWD/work/i3916/wo$n" --release --locked --bin wo
        python3 -B "$q-alt-l1map-rows/rebuild.py" --build "$PWD/work/i3916/rows$n"
        python3 -B "$d/place.py" "work/i3916/wo$n" "work/i3916/rows$n" >"work/i3916/v$n"
        bash "$d/check.sh" "work/i3916/wrap$n" >>"work/i3916/v$n"
        cmp "work/i3916/v$n" "$d/offline.txt"
    done
    python3 -B -m unittest tests.test_node115_alloc_unit_split tests.test_node115_alt_l1map_rows
    cargo +1.95.0 test --offline --locked --lib --manifest-path src/node115-risk-oracle-scaled-value/Cargo.toml --target-dir work/i3916/wrap1
    (cd "$d" && sha256sum -c MANIFEST.sha256)

## Evidence

Change types: non-ui

Test results: Ten Python tests and one risk library test passed. Two
independent builds produced identical placement and fixture logs.
The initial read before the rows build completed lacked its object
symbol. Replay uses completed builds only.

Proof of change: The inserts compare ring length at +0x18 against
64 using SETAE, combine with the nonzero search discriminator and
skip promotion on zero. Follow the direct calls through the sibling
cap-promotion-collect packet to these two complete .eh_frame intervals.
All addresses are ELF VAs.

| BTree caller | Vec FDE | Before | After | Placement witness |
|---|---|---:|---:|---|
| 0x23b0ae0 | [0x2370d80,0x2370fe9) | 597 | 617 | 0x2344480 |
| 0x5168930 | [0x5b85a00,0x5b85ba8) | 410 | 424 | 0x5b6fe00 |

Runtime logs: [offline.txt](offline.txt) records the threshold and call
bytes, compiler symbols, exception tables, full predictions, hashes,
mismatch offsets, 12 rejected controls and fixture totals.

## Implementation and comparison

Extract ELF symbols directly from the two builds. Check the raw bytes,
relocations and exception tables against RE-001 records. Different row
sizes give identical symbol bindings in both witnesses. Apply those
bindings to the held-out Rust functions without reading their call
operands. Each has four GOT-relative fields and one PLT-relative
field. Write slot or PLT VA minus field VA minus four. No final mask.
Changing each binding by eight breaks every associated use including
both frees. Corrupting either end of either LSDA fails independently.

Both functions read length at +24 and bound allocation by
floor(i64::MAX / 24). They copy a first run of min(length, capacity
minus head) rows and then the wrapped remainder. See the first
24-byte copy loops at 0x2370e50 and 0x5b85ac0. The first function
also unrolls wrapped copies. The compiled row types are layout
stand-ins. No private type names inferred.

The Rust fixture calls stage_cap on ascending unique keys. It derives
expected rows from the two physical runs, inserts the missing key at
its known rank and compares every resulting entry and map variant.
Capacities 64 and 71 cover all 135 heads, all vacant ranks, existing
clears, and both clear and present updates. 17,280 cases below and
17,550 at the threshold passed. These are synthetic Rust checks
against statically established behavior. No runtime differential claim.

## Results and limitations

Controller candidates to replace node115-alloc-unit-split-2370d80 and
node115-alt-l1map-rows-5b85a00 with witness placements. Gain 34 equal
positions over existing coverage. No gate change. Allocator internals,
full unwinding and whole ELF remain open. Next check the reverse path
from undersized tree through Vec collection and dying_next.
