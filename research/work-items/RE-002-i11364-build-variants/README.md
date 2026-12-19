# RE-002 #11364 · Unwind records of `other-build` windows, built with their own packets' variants

- Component ID: unwind records across components (delivery area 4 of #3929, issue #11364); windows of the
  packets named in [summary.json](summary.json) `packets`
- Target: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: none; the builds are the repository harnesses named in [builds.json](builds.json)
- Toolchain: rustc/cargo 1.95.0 (59807616e 2026-04-14), LLVM 22.1.2, x86-64 Ubuntu 24.04, offline (`--offline --locked`,
  crates from repository paths; RE-001-node115-alt-l1map-insert's lock also takes cc, find-msvc-tools, libc, shlex,
  tikv-jemalloc-sys and tikv-jemallocator from the box's existing `~/.cargo/registry` cache, checksums as pinned in
  its Cargo.lock, nothing downloaded); per-packet flags in builds.json
- Claim status: observation (verdict of every window below, from the node's records and compiled records; the rows,
  callees and code that callsites.json lists; the verdicts of the two family_b builds of `--rebuild-callsites`);
  inference (why rustc omits the row in the same crate); unresolved (the build condition of `0x18de720`, `0x3f303b0`)
- Scope included: compared windows (registry, complete FDE) that
  [RE-002-node115-unwind-comparison/results.tsv](../RE-002-node115-unwind-comparison/results.tsv) lacks or gives a
  worse verdict, that one of 61 variant builds of 15 `other-build` packets binds. Excluded: the other 113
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
| other-build | 2,586 | equal | 169,852 | 95,844 |
| other-build | 5 | call-site-ranges | 396 | 340 |
| not-built (bodies placed by link packets, compiled here by their source packet's crate) | 1,077 | equal | 73,060 | 32,198 |
| not-built | 6 | padding | 384 | 263 |
| build-failed | 15 | equal | 896 | 36 |
| registered after the bulk run | 402 | equal | 21,948 | 7,570 |
| **all new, equal** | **4,080** | equal | **265,756** | **135,648** |
| bulk `padding` | 8 | equal | 584 | 348 |
| bulk `call-site-ranges` | 3 | equal | 180 | 36 |

Round 3 added 33 builds of 8 packets (the last eight rows below): 1,140 more windows equal (+79,376 FDE bytes,
+44,666 table bytes), 4 more bulk `padding` windows equal, 6 `padding` windows (only the end-of-object padding of
the call-frame program differs), and no new call-site difference.

Totals by verdict are in summary.json `totals` (FDE and table bytes per verdict; 96 of the 4,080 equal windows have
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
| RE-002-i3929-json-collect-seq-p10 | v0 mangling, path remapped to /src (its rebuild.py --build) | 96 | 96 | 96 |
| RE-002-node115-elf-json-struct-readers | first and second (build.sh) | 77 | 77 | 77 |
| RE-010-alt-action-deserializers | 24/16/5/4/3 units through /tmp/node115-re010-action-deserializers (rebuild.py --build) | 62 | 59 | 59 |
| RE-002-node115-elf-json-small-map | value and reference (build.sh) | 60 | 60 | 60 |
| RE-008-alt-state-type-decoders | the 15 labelled builds of its README | 54 | 53 | 53 |
| RE-008-alt-spot-evm-outcome | 16/8/4/1 units | 47 | 47 | 47 |
| RE-002-node115-elf-root-enums | large, small, constructors (build.sh) | 37 | 37 | 37 |
| RE-001-node115-alt-l1map-insert | its rebuild.py probe build, 16 units | 27 | 27 | 27 |

These builds also bind windows of 18 further `other-build` packets (e.g. RE-010-alt-trading-state-json-trackers-and-value
71 of 71, RE-002-i3929-dep-coverage-wave2 64 of 64); summary.json `packets` lists every packet with its counts. Of
the 3,300 `other-build` windows, 2,591 now have a result (2,586 equal); 709 remain.

**Finding: where the packet's own build is used, the record follows the code.** Every window bound by these builds has
the node's full record (range, call-frame program, CIE, personality, exception table, type entries) except 5.

**Three call-site windows of the round-1 class 2 are settled.** `0x3f1b650`, `0x3f219a0`, `0x3f25bd0` (123 bytes each,
bulk `call-site-ranges`, class 2 of [RE-002-i11364-callsite-windows](../RE-002-i11364-callsite-windows/README.md):
the node omits the row of a tail call to a table-less callee that only calls sdallocx) are equal to
`drop_in_place<Result<alt_trading_json_decode::exch::Annotation, serde_json::Error>>` of the Band 2 build, record
`03b440b5a95cee25`. The function is a code twin (the tail-call target is a relocation field), so it shows that the
node's table is what rustc writes when the module sees that the callee cannot unwind; it does not name the node's
source type. Class 2 keeps `0x5a4c620` and `0x5a4e770` open.

**Five windows differ in call-site rows, and none of them changes what happens when an exception passes.**
records.jsonl keeps the compiled record of each: `0x1826cd0`, `0x2fab5b0`, `0x47fea80` (975 bytes, one compiled
record, family_b rmp+content@16), `0x18de720` (alloy-serde all64), `0x3f303b0` (family_b second+content@16).
[callsites.json](callsites.json) lists, for each, every call or tail jump whose row (landing pad, action) differs, as
the personality looks it up (return address minus one), and why the node shows that its callee cannot unwind:

| Window | Differing row | Callee in the node | Node / compiled row | Kind |
| --- | --- | --- | --- | --- |
| `0x1826cd0`, `0x2fab5b0`, `0x47fea80` | `+0x13b call [GOT 0x64e1268]` | `0x1567990`, 168 B, no table, no call: `unix_millis` ([RE-001-node115-epoch-millis-identity](../RE-001-node115-epoch-millis-identity/README.md), crate node115_base) | pad 950 / no pad | leaf |
| `0x18de720` | `+0x295 call [GOT 0x64e29f8]` | `0x4c288e0`, 665 B, no table, no call, one bounded jump table (33 entries at `0x90e0a0`, all inside): an rmp `any_num` ([RE-002-node115-rmp-recursive-link](../RE-002-node115-rmp-recursive-link/README.md)) | pad 6205 / no pad | leaf |
| `0x3f303b0` | `+0x2c call [GOT 0x64df4a0]` | sdallocx, declared nounwind | row without pad / none | sdallocx |
| `0x3f303b0` | `+0x3f jmp 0x3f420f0` | 213 B with a table that calls `_Unwind_Resume` | row without pad / none | tail jump |

A leaf (an FDE without exception table, no call, only jumps inside itself) cannot raise, so its landing pad is never
reached; a tail jump leaves no return address in this frame, so its row is never looked up. The tables are
byte-different but treat every call that can unwind the same way. This is the mirror of the round-1 class 2: there
the node omitted a row the rebuild kept, here the node keeps a row for a callee that cannot unwind.

**The deciding condition of `0x1826cd0`, `0x2fab5b0`, `0x47fea80` is that the callee is in another crate.** In the
family_b harness `Time::unix_millis` is an `#[inline(never)]` function of the caller's own crate; in the build it is in
another codegen unit (`cgu.03`, the caller in `cgu.00`, declared there and called through the GOT as in the node), and
rustc still omits the row. [unix-millis-other-crate.patch](unix-millis-other-crate.patch) moves the same body into the
harness's second crate `alt_u256` and leaves a forwarding `#[inline(always)]` method. `verify.py --rebuild-callsites`
builds the harness (rmp+content, 16 units) as committed and with the patch, then reverts it and requires the harness to
be unchanged. Result (offline.log): as committed 53,965 equal / 30 padding / 3 call-site-ranges; with the patch
53,968 / 30 / 0. Exactly the three windows change, each to the node's full record; no other window changes. The node
agrees: `unix_millis` is `node115_base::time::unix_millis` there, reached from other crates through GOT slot
`0x64e1268` (59 call sites). Inference, not verified: rustc marks a function of the same crate that it knows cannot
unwind as `nounwind` even in another codegen unit, and cannot do so across crates. The reconstruction already keeps
the function in `src/node115-base`, so no source changes; harnesses that inline such a helper into the caller's crate
will show this row difference. `0x18de720` (callee `any_num` in an rmp crate) and `0x3f303b0` (the node's tail callee
can unwind, the rebuild's does not; a type with a drop that can unwind) are not rebuilt here.

Negative controls of this part (all rejected): for each of the five windows, the compiled table with the landing pad of
a call that can unwind removed must not be called the same behaviour; `0x3f420f0` (table, `_Unwind_Resume`) must not be
called a callee that cannot unwind; `0x1567990` with a call written over its first bytes must not be called a leaf.

Build notes (recorded in builds.json): RE-010-alt-action-serializers' rebuild.py stops after building, when it compares
with `order-wire/delta.json.gz`, an LFS pointer in this checkout; serde-family-b's build.sh sets the target linker to
`true`, which on a Linux host is also the build scripts' linker (exit 101), so its loop is run with the host linker,
whose last step (linking `family_b_bin`) fails after every object is written. Neither step changes an object.
RE-002-i3929-json-collect-seq-p10 and RE-010-alt-action-deserializers are built by their own rebuild.py, whose
comparison step after the build may fail without changing an object. RE-001-node115-alt-l1map-insert's compile_probe
is run as written except for `--offline`.

## Reproduce

```sh
P=research/work-items/RE-002-i11364-build-variants
python3 $P/verify.py                    # recheck results.tsv against the node and the registry; no compiler
python3 $P/verify.py --build RE-002-node115-elf-root-constructors RE-002-node115-elf-root-shapes \
    RE-010-alt-trading-state-json-decoders RE-002-node115-serde-family-b RE-002-node115-deps-wave-alloy-serde \
    RE-002-node115-deps-wave-tasks RE-010-alt-action-serializers --report    # ~1 h on 16 cores, offline
python3 $P/verify.py --build RE-002-i3929-json-collect-seq-p10 RE-002-node115-elf-json-small-map \
    RE-002-node115-elf-json-struct-readers RE-010-alt-action-deserializers RE-008-alt-spot-evm-outcome \
    RE-008-alt-state-type-decoders RE-002-node115-elf-root-enums RE-001-node115-alt-l1map-insert --report  # ~50 min
python3 $P/verify.py --rebuild-callsites    # family_b with and without unix-millis-other-crate.patch, ~5 min
```

The ledger is kept in `work/build-variants/ledger.pickle`; later runs add builds to it. [offline.log](offline.log)
holds the per-variant output of the run that wrote these files (checkout path replaced by `<repo>`).

The check without compiler requires, for every row: the window is still registered as compared over a complete FDE;
`equal` exactly when the stored record digest is the digest of the node's record; the bulk result named in the row is
the bulk ledger's; for `padding`, a compiled program that differs from the node's only in the end-of-object padding;
a kept compiled record for every other verdict; totals equal to summary.json. Five negative controls must be
rejected: an equal row's digest altered, an equal row relabelled padding, a bulk result invented, an equal row
dropped, a differing row claimed equal, a padding record changed in its program (all rejected, see offline.log). It
also recomputes callsites.json from the node and the kept compiled tables and requires it unchanged.

## Next

Add the next `other-build` packets to builds.json: RE-010-i3912-direct-action-serializers (2 of 104 bound; its README
records no build settings, so its variants have to be found first, e.g. through the fixed path of
RE-010-alt-action-serializers), then RE-007-node115-dex-registry-identity-batch-9 (40), RE-002-node115-rust-vendor-wave6-census (30),
RE-008-node115-consensus-referenced-helpers (27) in open.tsv order, and rerun `--build ... --report`. Rebuild
`0x18de720` with the rmp helper in another crate, as for `unix_millis`.
