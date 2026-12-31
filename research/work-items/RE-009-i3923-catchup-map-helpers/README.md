# RE-009 #3923 · Two history maps in the catch-up selector

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `46972983ba8ea0768f5e685950ac51aa55d19313` on #59758.
ELF virtual addresses. The two histories are ABCI consumers of shared
Rust library code. No additional windows or gate changes.

## Why four callers were a byte short

The [earlier comparison](../RE-009-i3923-catchup-cleanup/layout.md)
identified two collection bodies of 418 bytes against 419, and two
queue insertions of 260 against 261. All four Rust calls to the large
sort or the growth function used a five-byte direct call. Their node
counterparts use a six-byte indirect call through a GOT slot.

This probe moves the original `Raw` and `Linked` row declarations to
the existing front crate and retains a second consumer of each
operation there. The [Rust code](map_users.rs) pushes onto a queue
and collects a queue into a tree. This instantiates the same
specializations upstream. In one ThinLTO build, rustc emits the
following complete functions and the indirect forms. No assembly,
byte edits, IR scheduling or supplied displacements are used to
obtain the new helper sections.

| Selector field | Function | Changed field | GOT slot | Destination |
|---|---|---|---|---|
| +0x36a | Raw collect 0x23b34d0 | +0x16d | 0x64e57c0 | 0x4f42bf0 |
| +0x44f | Raw insert 0x24bc480 | +0x2b | 0x64e5d60 | 0x57fdec0 |
| +0x1120 | Linked collect 0x23a9160 | +0x16d | 0x64e5498 | 0x4f3aa80 |
| +0x11e4 | Linked insert 0x24bcd50 | +0x2b | 0x64e5da0 | 0x57fefc0 |

Offsets in the first column are relative to 0x2d25620 in #115.
The corresponding four calls in the **8,051-byte** Rust selector are
at field offsets +0x36a, +0x44f, +0x1110 and +0x11d4. Its bytes and
all 199 relocation offsets, kinds and addends agree with the earlier
ordinary object. The verifier pairs the four calls through symbols in
the earlier ordinary and scheduled records, checks the actual node call
destinations, and follows the new ordinary object's own relocation
symbols to choose the four Rust definitions. The 8,099-byte scheduled
selector is earlier assisted evidence only. The prior maintenance
comparison remains separate. This experiment reuses its vector-backed
control, so it makes no NativeHub identity claim.

## What agrees

- Four immediate callees, 1,246 of 1,360 bytes raw and 1,240 of
  1,240 outside the 30 four-byte compiler fields. The verifier checks
  referenced source locations, panic text and import and local-code
  bindings.
- The two 263-byte sort functions lead to two 1,710-byte drift sorts.
  The two 155-byte growth functions refer to one 100-byte `grow_one`
  through distinct slots. Its call at field +0x36 reaches the 233-byte
  allocation helper at 0x5963650. Supplying the resize operation in the
  projection of jemalloc accounts for calls to realloc and rallocx.
  The align/size choice follows the repository's
  [tikv-jemallocator 0.6.0](../../../src/node115-risk-spot-keyed-refresh/vendor/tikv-jemallocator-0.6.0/src/lib.rs).
  The projection is compile-only. There is no allocator execution.
- Including the shared queue copy and tree bulk push, these are **14
  distinct starts**. Of 8,444 bytes, 8,082 agree raw and all 8,052
  outside compiler fields agree. The 16 selected Rust definitions
  include two pairs folded at the same addresses. The totals count
  each address only once.

The [compiler table](compiler.json) keeps unplaced section bodies,
RELA records, frames and graph edges. Only the LLVM unit suffix on
displayed symbol names is removed, after resolving the complete name.
The [verifier](verify_maps.py) checks the 98 fields on distinct bodies,
including their instruction forms, destinations, GOT, dynamic memory
imports, unwind PLT, strings and source positions. The frame check covers
CIE, CFA, personality, LSDA, type records, 22 call-site entries and
filters through the existing unwind reader. None of these sections
requires a TLS field or a relaxation. [The log](offline.log) gives
the individual measurements and the compiler output digest.

## Controls and limits

Omitting just the tree consumers restores both direct sort calls and
418-byte lengths. The two queue bodies remain unchanged. Omitting
just the queue consumers restores both direct growth calls and 260-byte
lengths while preserving both collections. Reverting just the resize
operation gives a 349-byte helper using a copy and sized release.
Every individual fixed-byte flip in the four primary functions is
rejected. Crossing the two sort or two growth symbols is rejected even
though the lengths agree. Tests also change a slot, a frame, a nested
source location and the field list.

These consumer choices and the crate boundary are inferred. No
independent link, whole-selector reconstruction or complete call
closure follows. The vector collector at 0x2347ba0 is 450 versus 711
bytes. The quicksort descendants are 1,382 versus 1,366. Calls beyond
the selected set are checked as boundaries. The next question is how
the vector collector and queue fold share a codegen unit without
changing these callers.

## Reproduction

From the repository root on Linux x86-64, use Rust 1.95.0, Python 3.12,
Capstone 5.0.7 and pyelftools 0.33. The first pass needs only source,
the installed Rust toolchain and prior packet metadata. Run it without
the artifacts directory. Use the authenticated read-only, noexec
capture for the second pass. Neither the probe nor node is launched.

```sh
p=research/work-items/RE-009-i3923-catchup-map-helpers
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
export CARGO_NET_OFFLINE=true RUSTUP_NO_UPDATE_CHECK=1 RUSTUP_TOOLCHAIN=1.95.0
out=$(mktemp -d)
unshare -Urn python3 -B "$p/build_maps.py" "$out/one.json"
unshare -Urn python3 -B "$p/build_maps.py" "$out/two.json"
cmp "$out/one.json" "$out/two.json"
unshare -Urn python3 -B "$p/verify_maps.py" --fresh "$out/two.json"
unshare -Urn python3 -B -m unittest discover -s tests -p test_catchup_map_helpers_115.py -v
```

The compiler uses 18 front units and 16 selector units. An initial
compile locates the two iterator and drop symbols for the earlier
projection's attribute settings. The earlier inlining and thread-release
assumptions persist. Only saved-temps final objects supply comparisons.
