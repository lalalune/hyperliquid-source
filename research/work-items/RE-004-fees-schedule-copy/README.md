# RE-004 #3913 · Which NewFeeSchedule does 0x28d12e1 reach?

Fees, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis on ea08a1903171829b6915179c1412e7798c29d2c8. All addresses
are ELF virtual addresses with exclusive ends. No new windows or gate change.

## Observation

0x28cd7a0 calls 0x1d73fc0 at 0x28d12e1. The latter reaches 0x1e41c80
at 0x1d74009 and 0x1daf420 at 0x1d7409e and 0x1d740cd. The reader also
uses the same cleanup at 0x1e430a3. The last two sequence fields go via
0x1d6f1c0 and 0x1d72550 to 0x22aa1d0 and 0x22a47f0. The same two
option readers are called directly in map mode at 0x1e42494 and
0x1e422bd. Their field names are stakeDiscountTiers and
weighSpotVolumeDouble at 0x5d2c26 and 0x5d2c38. The literal and
eight-entry table at 0x5cfdd4 agree with the [vote reader model](../RE-005-i3912-vote-fee-json/).
This supports another JSON NewFeeSchedule parse and cleanup. The
enclosing executor's full behavior and the original crate graph are open.

## Placement

| FDE interval | FDE | Original model placement | Raw equal | Fields | LSDA |
|---|---|---|---:|---:|---|
| 0x1d73fc0..0x1d740fb | 0x10ae990 | 0x5258d10 | 284/315 | 9 | 44 at 0x1c7058 |
| 0x1e41c80..0x1e43c95 | 0x10c1ac0 | 0x5268f00 | 7650/8213 | 152 | 296 at 0x1d300c |
| 0x1daf420..0x1daf4f7 | 0x10b84dc | 0x525c120 | 193/215 | 7 | 16 at 0x1ca9cc |

The exact same three compiled bodies place at the second addresses.
There are 0 raw-identical, 3 relocation-qualified and 0 unmatched bodies,
8127/8743 raw bytes, 8071/8071 fixed bytes. No additional coverage.
The original locations remain the canonical evidence. 120 references
change destination. All 168 four-byte fields change displacement.
compare.py maps each original destination to one target-derived
hypothesis shared by every occurrence. It checks literals, dynamic slots,
table entries, location records, vtable bindings, fixed callee bytes
and exact S+A-P placement. comparison.json uses source offsets in the
[vote object archive](../RE-005-i3912-vote-fee-json/bodies.bin).
offline.log includes 34 CFI rows, 55 call sites, raw LSDAs, both
extent shifts per body, a low-bit mutation at every byte and rejection
of every original displacement in the second placement.

## Replay

Run from the repository root with Rust 1.95.0, Python 3.12.3 and
pyelftools 0.33 on Linux x86-64. Use fresh work directories. Only
compilation and static parsing are needed.

```sh
set -eo pipefail
p=research/work-items/RE-004-fees-schedule-copy
q=research/work-items/RE-005-i3912-vote-fee-json
d=work/schedule-copy
mkdir -p "$d"
python3 -B research/work-items/RE-005-i3912-liquidate-rmp/liquidate.py "$d/control" --build --control
for i in a b; do bash "$q/build.sh" "$d/$i" "$d/control"; done
python3 -B "$p/compare.py" "$d/a" "$d/b" | diff -u "$p/offline.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The upstream vote packet's separate census.py replay raises ValueError
on census.json here. Both the documented control and an alternate
jemalloc build reproduce its bodies.bin exactly. There are 72 differences
in Rust and LLVM symbol suffixes. The cause is unresolved. compare.py
runs that packet's measure function on both builds and checks the archived
body bytes, a one-to-one mapping of changed names after dropping only
trailing Rust and LLVM hashes for the spelling check, and equality of
all remaining record fields. It uses full names for lookup and requires
both live comparisons to agree including suffixes. The original vote
packet is unchanged.

The vote harness uses six final codegen units, ThinLTO and vendored
serde_json 1.0.152. Its 16-unit control gives 335 and 8584 bytes for the
wrapper and reader. With 1.0.154 the error helper grows from 102 to 207.
Pass --write after both directories to regenerate comparison.json.

## Limits

The B-tree drop at 0x2474d20 has 14 differences outside its fields.
The shared string parser via 0x64e08f8 measures 1069 vs 619 bytes.
The formatter comparisons check fixed bytes only. No full symbol,
data, unwind relocation, indirect call or transitive helper identity.
Next isolate the tree destructor's inlining context.
