# RE-002 #11364 · Unwind records of `other-build` windows, built with their own packets' variants

- Component ID: unwind records across components (delivery area 4 of #3929, issue #11364); windows of the
  packets named in [summary.json](summary.json) `packets`
- Target: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: none; the builds are the repository harnesses named in [builds.json](builds.json)
- Toolchain: rustc/cargo 1.95.0 (59807616e 2026-04-14), LLVM 22.1.2, x86-64 Ubuntu 24.04, offline (`--offline --locked`,
  crates only from repository paths); per-packet flags in builds.json
- Claim status: observation (verdict of every window below, from the node's records and compiled records);
  unresolved (why 5 windows still differ in call-site rows)
- Scope included: compared windows (registry, complete FDE) that
  [RE-002-node115-unwind-comparison/results.tsv](../RE-002-node115-unwind-comparison/results.tsv) lacks or gives a
  worse verdict, that one of 28 variant builds of 7 `other-build` packets binds. Excluded: the other 121
  `other-build` packets, `not-built` placement packets as such, whole-section comparison.
- No code window is registered and no gate changes. The bulk results.tsv is not edited; this packet is a
  supplement in the same verdict language.

## Question

The bulk comparison builds each harness once with its own Cargo profile. Its open.tsv leaves 3,300 windows
`other-build`: the crate was built, but the packet needs several codegen-unit counts, features or a fixed checkout
path. Do those windows have the node's unwind record when the packet's own documented build is used?

## Result

[verify.py](verify.py) is the per-packet build-variant hook asked for in #11364: `--build PACKET` runs the build that
[builds.json](builds.json) records for the packet (its own script, variants and fixed path), reads every variant's
objects with the reader and binding rule of [compare.py](../RE-002-node115-unwind-comparison/compare.py) (code equal
outside relocation fields; `Ledger` imported from that file, not copied), and writes the verdicts.

| Bulk status of the window | Windows | Result here | FDE bytes | Table bytes |
| --- | ---: | --- | ---: | ---: |
| other-build | 2,150 | equal | 137,024 | 74,765 |
| other-build | 5 | call-site-ranges | 396 | 340 |
| not-built (bodies placed by link packets, compiled here by their source packet's crate) | 579 | equal | 41,040 | 15,751 |
| build-failed | 15 | equal | 896 | 36 |
| registered after the bulk run | 196 | equal | 7,420 | 430 |
| **all new, equal** | **2,940** | equal | **186,380** | **90,982** |
| bulk `padding` | 4 | equal | 240 | 64 |
| bulk `call-site-ranges` | 3 | equal | 180 | 36 |

Totals by verdict are in summary.json `totals` (FDE and table bytes per verdict; 96 of the 2,940 equal windows have
fewer than 8 code bytes outside relocation fields, the bulk comparison's `WEAK` limit, and identify little).

Per packet (windows of the packet in open.tsv / with a result here / equal):

| Packet | Variants | Windows | Result | Equal |
| --- | --- | ---: | ---: | ---: |
| RE-010-alt-action-serializers | 14: 24/15/12/6/3/2 units, inline-maps 16/7/5/4/2, separate-unit 4/3, fixed path | 400 | 393 | 393 |
| RE-002-node115-elf-root-constructors | edition 2024, thin LTO, 4 units | 388 | 388 | 388 |
| RE-010-alt-trading-state-json-decoders | Band 2 (`--features alt_trading_json_decode/second`) | 354 | 354 | 354 |
| RE-002-node115-deps-wave-alloy-serde | all@64, all@8, pack-slice@4, json-str@16 | 236 | 236 | 235 |
| RE-002-node115-serde-family-b | rmp/json/second + content @16, v0 mangling | 225 | 225 | 222 |
| RE-002-node115-deps-wave-tasks | structs/blocks, tokio at 2/16 units | 166 | 166 | 166 |
| RE-002-node115-elf-root-shapes | large and small payload | 127 | 127 | 127 |

These builds also bind windows of 12 further `other-build` packets (e.g. RE-010-alt-trading-state-json-trackers-and-value
71 of 71, RE-002-i3929-dep-coverage-wave2 64 of 64); summary.json `packets` lists every packet with its counts. Of
the 3,300 `other-build` windows, 2,155 now have a result (2,150 equal); 1,145 remain.

**Finding: where the packet's own build is used, the record follows the code.** Every window bound by these builds has
the node's full record (range, call-frame program, CIE, personality, exception table, type entries) except 5.

**Three call-site windows of the round-1 class 2 are settled.** `0x3f1b650`, `0x3f219a0`, `0x3f25bd0` (123 bytes each,
bulk `call-site-ranges`, class 2 of [RE-002-i11364-callsite-windows](../RE-002-i11364-callsite-windows/README.md):
the node omits the row of a tail call to a table-less callee that only calls sdallocx) are equal to
`drop_in_place<Result<alt_trading_json_decode::exch::Annotation, serde_json::Error>>` of the Band 2 build, record
`03b440b5a95cee25`. The function is a code twin (the tail-call target is a relocation field), so it shows that the
node's table is what rustc writes when the module sees that the callee cannot unwind; it does not name the node's
source type. Class 2 keeps `0x5a4c620` and `0x5a4e770` open.

**Five windows differ in call-site rows** (records.jsonl keeps the compiled record of each): `0x1826cd0`, `0x2fab5b0`,
`0x47fea80` (895 literal bytes, rmp+content@16, one compiled record for all three), `0x18de720` (all64), `0x3f303b0`
(second+content@16). They are the same kind as the 13 windows of the bulk run; which call decides their rows is not
analysed here.

Build notes (recorded in builds.json): RE-010-alt-action-serializers' rebuild.py stops after building, when it compares
with `order-wire/delta.json.gz`, an LFS pointer in this checkout; serde-family-b's build.sh sets the target linker to
`true`, which on a Linux host is also the build scripts' linker (exit 101), so its loop is run with the host linker,
whose last step (linking `family_b_bin`) fails after every object is written. Neither step changes an object.

## Reproduce

```sh
P=research/work-items/RE-002-i11364-build-variants
python3 $P/verify.py                    # recheck results.tsv against the node and the registry; no compiler
python3 $P/verify.py --build RE-002-node115-elf-root-constructors RE-002-node115-elf-root-shapes \
    RE-010-alt-trading-state-json-decoders RE-002-node115-serde-family-b RE-002-node115-deps-wave-alloy-serde \
    RE-002-node115-deps-wave-tasks RE-010-alt-action-serializers --report    # ~1 h on 16 cores, offline
```

The ledger is kept in `work/build-variants/ledger.pickle`; later runs add builds to it. [offline.log](offline.log)
holds the per-variant output of the run that wrote these files (checkout path replaced by `<repo>`).

The check without compiler requires, for every row: the window is still registered as compared over a complete FDE;
`equal` exactly when the stored record digest is the digest of the node's record; the bulk result named in the row is
the bulk ledger's; for `padding`, a compiled program that differs from the node's only in the end-of-object padding;
a kept compiled record for every other verdict; totals equal to summary.json. Five negative controls must be
rejected: an equal row's digest altered, an equal row relabelled padding, a bulk result invented, an equal row
dropped, a differing row claimed equal (all rejected, see offline.log).

## Next

Add the next `other-build` packets to builds.json in open.tsv order (RE-010-i3912-direct-action-serializers: 2 of 104
bound so far, RE-002-i3929-json-collect-seq-p10 96, RE-002-node115-elf-json-struct-readers 20 left,
RE-010-alt-action-deserializers 62) and rerun `--build ... --report`. Reduce the five new call-site windows to their
deciding call with RE-002-i11364-callsite-windows/verify.py's method.
