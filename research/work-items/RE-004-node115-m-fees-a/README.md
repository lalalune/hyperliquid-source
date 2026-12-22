# RE-004 #3913 — Four fee rates in two MessagePack writers

Can one independent Rust implementation of the fee value serializer recover
both complete FeeRateMapSerde specializations? Linux x86-64 node #115,
artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference main 45bdeafe4ff102700e1fd6186ba8396f6b380345.
The [fees inventory](../RE-004-node115-fees-function-inventory/README.md)
and [prior comparison](../RE-004-fees-rate-tuple/README.md) associate
lalalune/hyperliquid-source #3913 with fees. Both IDs remain extent mismatches
in dep-vendored-crates-06.json on this revision. The issue is valid by
repository evidence. No live issue lookup.

## Evidence

Change types: non-ui

Proof of change: [records](records.json), [compiler output](bodies.bin)
and [replacement rows](candidates.json). Keep the existing IDs and
vendored-crates classification for the two rmp-serde functions that inline
the independently written Lanes implementation. No additional standalone
Lanes body, helper credit, registry edits or gate claim.

| ELF VA range, exclusive end | Writer | Previous bytes | New / target | Raw equal |
|---|---|---:|---:|---:|
| 0x52f6ef0..0x52f71f4 | owned | 425 | 772 / 772 | 737 |
| 0x52f88e0..0x52f8b84 | borrowed | 487 | 676 / 676 | 638 |

Runtime logs: [offline comparison and controls](offline.log), [independent Rust test](tests.log).
No captured code executes.

Test results: Both full bodies qualify after relocation. Neither matches raw.
All 11,584 individual bit changes to target code fail comparison including
the operand fields. The adapted prior wire test passes 702 encodings over
three byte modes, requested capacities 0 through 38 and both writers.
It checks signed zeros, subnormals, infinities, NaN payloads, swapped and
missing lanes and the extension error against the observed format.
make doctor passed. make verify validated signatures and imports then
failed on the existing tools/elf_index.py packet digest. Full checks and
integration remain centralized.

## Replay

From the checkout root with the locked dependencies available offline,
Python 3.12.3, Capstone 5.0.7, pyelftools 0.32 and rustc 1.95.0 (59807616e).

```sh
p=research/work-items/RE-004-node115-m-fees-a
bash "$p/replay.sh" && (cd "$p" && sha256sum -c MANIFEST.sha256)
```

replay.sh builds under work/m-fees-a using the existing MIT
RE-004-node115-fee-day-parent-owned-rmp harness and lock, serde 1.0.229,
rmp-serde 1.3.0, ThinLTO, opt-level 3, overflow checks, seven binary
codegen units and LLVM inline thresholds 390 and 100 (cold).
rates.rs adapts the MIT RE-004-fees-rate-tuple probe driver. TrialRates
and the other types provide generic compilation context. The test reuses
that packet's checks.rs with the new constructor. compare.py uses its
census routines to verify direct E8 callers, instructions and unwind data.
Pass --write to replay.sh to regenerate the comparison files.

## Observations and inference

Nine calls supply the 15-byte name at 0x929be6. The two functions
compare serializer bytes +28 and +12 with 2. At 0x52f6f3b and 0x52f892f
the first load precedes the 0x94 array marker on one path and follows
the marker on the other. Both proceed through offsets 8, 16 and 24.
Owned code inlines three 0xcb markers and byte swaps. Borrowed code
has five write_f64 sites including two alternatives for the first value.

Copying each f64 before serialize_element allows the ForceAll probe to
consume the first value before writing the header. Explicitly matching
the tuple creation result reproduced the four-byte length store at
0x52f7054. During exploration using ? there yielded 773 and 677 bytes
with eight-byte stores. The matches establish a compatible lowering.
Original source syntax, compiler flags and the economic meaning of each
lane remain unknown.

The comparator requires complete FDEs and whole post-LTO STT_FUNC sections.
It places only 20 PLT32 calls at the prior pinned destinations and two
PC32 references to the exact 21-byte error literal at 0x9205ed. All fields
are four bytes with addend -4. CIE and FDE programs agree excluding CIE and
initial PC references. No other masks. Binding symbols and destinations
does not establish a common linked build of the helpers. In particular
the owned tuple end object is 431 bytes versus 324 at 0x5325140. Next
reconcile that inlining difference. Indirect users, global placement,
whole ELF identity and remaining fee arithmetic are open.

## Independent replay in another checkout

The original raw symbols remain in `records.json`. The replay keeps the
new raw report in `work/m-fees-a-rebuilt.json`. For comparison of
the reports only, symbol names omit Rust's crate hash, LLVM's numeric
suffix and the hash in anonymous local labels. This has no effect on
comparison of code bytes, addresses, relocation sites or callee roles.
The object FDE comparison also ignores bytes 4 through 7, the relative
pointer to the CIE. The replay follows each pointer and compares the
referenced CIE against #115 before comparing the reports. It retains
the target FDE and every other object FDE byte.
