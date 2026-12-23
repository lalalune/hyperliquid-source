# RE-007 #3916 · Link the two L1Map inserts called from oracle cap staging

Linux x86-64 node #115 artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base a0f935bafb22b511407c196b1451382fc8aba739. Risk caller evidence
for two existing foundation windows. MIT replay reuses the MIT
RE-001-node115-alt-l1map-insert Rust probe and its Cargo.lock.
The sibling cap-occupied packet establishes the calling convention.

## Reproduce

From repository root, Python 3.12.3 and rustc 1.95.0 (59807616e).
The first offline build lacked cc 1.13.0. Locked Cargo fetch from
crates.io supplied it and find-msvc-tools 0.1.17. With cache populated
omit the fetch. No node or compiled probe execution.

    p=research/work-items/RE-001-node115-alt-l1map-insert
    d=research/work-items/RE-007-node115-risk-oracle-scaled-value/cap-insert-link
    cargo +1.95.0 fetch --locked --manifest-path "$p/Cargo.toml"
    for b in work/i3916/compiled work/i3916/compiled2; do
        CARGO_NET_OFFLINE=true python3 -B "$p/rebuild.py" --build "$PWD/$b"
        python3 -B "$d/link.py" "$b" "$b/result.bin" >"$b/result.txt"
        cmp "$b/result.bin" "$d/linked.bin"
        cmp "$b/result.txt" "$d/offline.txt"
    done
    (cd "$d" && sha256sum -c MANIFEST.sha256)

## Evidence

Change types: non-ui

Test results: Two offline release builds, ThinLTO, overflow checks,
16 codegen units, saved ELF objects, v0 mangling. The original replay
checks 43 windows and 574 fields. Both new comparisons agree byte
for byte including logs. Baseline make verify failed on an unrelated
src/evm-rpc/src/handlers.rs packet digest and catalogue-check failed
at tools/byte_progress.py:390 on unpinned evidence.

Proof of change: Actual rel32 calls at ELF VAs 0x2c4f340 and
0x55bbe90, 0x55bc920 select the first and second body respectively.
Both have the compiler exception table recorded in the log.

| Existing foundation ID suffix | Complete ELF FDE | linked.bin offset | Before | After |
|---|---|---:|---:|---:|
| 2dbefa0 | [0x2dbefa0,0x2dbf409) | 0 | 1077 | 1129 |
| 4dd3d10 | [0x4dd3d10,0x4dd4179) | 1129 | 1084 | 1129 |

Runtime logs: [offline.txt](offline.txt) includes source and target
hashes, relocation tuples, helper masks, failed trials with differing
offsets, successful fields and controls. No mask on either final body.
Single-bit changes to code, vacant call, Location and unwind fields
break both comparisons. Wrong helper placements fail in the trial log.

## Implementation and comparison

For u64_opt_u64 the object has 13 disjoint four-byte PC-relative
fields. Use symbol or GOT slot plus addend minus field VA. Sibling
FDEs 0x2dc1c50 and 0x4dd0660 supply shared deallocation and expect
slots, unwind PLT, diagnostic and base/src/l1_map/entry.rs:64:17
Location. The measured insert displacements never seed candidates.

Six helper symbols use finite search. Full same-size FDE comparison
excluding compiler relocation fields gives 15 binary searches, four
vacant entries and four Vec collections. Same-build BTree collection,
deque insert and dying_next give zero hits at lengths 406, 252 and
958. Retain these negatives. Sibling calls identify alternative Rust
layouts in RE-001-node115-alt-l1map-library function 5 (Option<f64>
stand-in) and RE-002-node115-wave20-sysroot-mono-census by method,
extent and sibling source hash. Recheck every candidate outside its
recorded relocation fields. This yields 4, 21 and 3 placements at
407, 253 and 938 bytes respectively.

Disjoint fields allow testing 60,480 combinations per caller by 56
individual symbol trials, requiring the same binding at repeated
uses. Exactly one combination per caller survives. This is selection
against observed bytes, not independent prediction of linker order.

## Results and limitations

Controller candidate for finite placement replacement of existing
node115-alt-l1map-insert-2dbefa0 and node115-alt-l1map-insert-4dd3d10,
keeping foundation attribution and original evidence. Gain 97 equal
positions, zero additional covered bytes. No global edits or gate.
Helper identities outside the masks, private types and whole unwind
behavior remain open. Next resolve the 407-byte BTree collection's
outgoing calls against the ring promotion path.
