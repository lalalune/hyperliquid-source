# RE-012 #3921 forward position tree cursor

Info API, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 615d30259e1935f69b930dcfe5fd5e2c617fb390. Previously unresolved
non-span iterator. Independent MIT position_cursor.rs now projects one
forward step, including internal entries, on immutable synthetic images.

## Reproduce

From root, Linux x86-64. Versions, hashes and raw results in offline.log.
Only generated test drivers run. No captured execution or Cargo changes.

    p=research/work-items/RE-012-position-integer-115/tree-cursor
    python3 "$p/check.py" | cmp - "$p/offline.log"
    rustfmt --edition 2021 --check src/node115-position-integer/position_cursor.rs "$p/driver.rs"

make verify passed at base. make catalogue-check fails on stale README.md.

## Evidence

readelf -wf and objdump -dw -Mintel, ELF VAs. Capstone covers all
126 instructions of [0x238ddb0,0x238dfd4). Both calls at 0x2371073
and 0x23712c5 consume RAX as a key pointer and RDX as value pointer.
Remaining +64 gates the tag check and decrements first. Tag 1 with
null +8 initializes from root +16 and height +24 via child zero +808.
Exhaustion at count +802 climbs parent +704 and edge +800. For an
internal hit the right edge +816+8*i and repeated child zero steps
prepare a leaf cursor, while the original node supplies +712+8*i
and +64*i at 0x238df81. Other hits advance the index. Both failure
calls through 0x64df830 resolve to 0x1680c10, effects unmodeled.

## Comparison and limits

157 runs (1802 protocol lines including setup), comparing every step
including nine state words, key, first 60 value bytes and terminal
result against recursive in-order construction independent of ascent.
Eight shapes include sparse synthetic depths 8 and 9 for unrolling,
full 11-slot nodes, partial cursors, shortened counts and overrun.
Bad tags, missing and short images included. rustc edition 2021
opt 0 and 3 agree, all eight optimized mutations diverge. Shared
grouped-flat compare also prints unused risk source hashes.
Image errors are local checks. Assumes valid stable links and
representable heights. No identity, masks, registration or gate.
Next join this cursor lazily to both response producers.
