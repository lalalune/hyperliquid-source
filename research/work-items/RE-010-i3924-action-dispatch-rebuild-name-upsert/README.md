# RE-010 #3924: owned display-name upsert and representation transitions

- Component: action-dispatch; worker 18, resumed round 8.
- Target: Linux x86-64 hl-node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source base: `432db8c93` on `codex/verified-round8-18`.
- Claim: independently authored, complete normal-return storage operation in
  `src/node115-display-name-state/upsert.rs`, backed by static instructions and
  authored tests. The full compiler body is **unmatched**, not binary identity.

## Selection and scope

Earlier worker commits `c1bd32c4c`, `0575f4647` and `c2d437f4e` recover the
wrapper, core ownership and tree cursor. They remain preserved on their branches;
this work does not require or modify those pending packets. The highest-address
core mutation call, erase `0x2dcd870`, already has a foundation comparison, as do
its `0x26e0c20`, `0x24e4fb0` and `0x24c9000` dependencies. This packet therefore
selects the next mutation callee, upsert `0x2dbff30`, which has no registered
comparison at the inspected main revision.

The existing display-name crate only exposed the logical BTreeMap core. The
new `NameRows::upsert` implements its owned compact/tree storage operation.
The packet-local `candidate.rs` compiles that module directly; it is not exported
by the existing library. The library source is pinned by prior evidence and
remains unchanged. It has no mocked mutation callbacks or new
dependencies. It delegates standard collection allocation, searching, insertion
and destruction to Rust alloc. It is not connected to the integrated node.
The existing MIT `node115-base::l1_map` already implements generic hybrid-map
semantics; this packet does not claim to discover that container abstraction or
its thresholds. Its contribution is the display-name specialization, complete
upsert-body observations, ownership tests, and first full compiler comparison
for this direct core edge. It does not replace the shared generic map.

Checked `git log --all`, current action-dispatch implementation paths,
`research/catalogue/components.json`, the empty seed-candidates catalogue,
byte-coverage records, display-name path/state packets and foundation map-removal
coverage. No imported source, previous packet, shared registry or gate changed.

## Reproduce

From repository root, with the authenticated artifact, Python 3.12.3,
Capstone 5.0.7, pyelftools 0.33 and rustc 1.95.0 (59807616e 2026-04-14):

```sh
mkdir -p work
make doctor verify > work/worker18-doctor-verify-final.log 2>&1
python3 research/work-items/RE-010-i3924-action-dispatch-rebuild-name-upsert/replay.py
cargo +1.95.0 test --offline --locked -j2 --manifest-path src/node115-display-name-state/Cargo.toml
cargo +1.95.0 test --offline --locked -j2 --release --manifest-path src/node115-display-name-state/Cargo.toml
sha256sum -c research/work-items/RE-010-i3924-action-dispatch-rebuild-name-upsert/MANIFEST.sha256
```

Replay needs no arguments and writes only ignored `work/round8-18/name-upsert`.
`--record` is an explicit authoring option; ordinary replay compares retained
records without rewriting them. Builds are sequential. The target is only read;
only the authored Rust checks execute. No captured execution or emulation occurs.
A second copy of the required repository files under an independent path in
`work/worker18-relocated-check` also passed replay. Compiler path remapping makes
recorded function bytes and anonymous relocation names independent of checkout
path; no code bytes or relocation fields are patched.

## Original observations

All addresses are linked ELF virtual addresses. Full FDE:
`0x2dbff30..0x2dc06d2`, **1,954 bytes**, directly called at `0x2c76685` inside
core FDE `0x2c76380..0x2c766dc`. The complete original bytes are decoded in
`original.tsv`; every internal branch destination is an instruction boundary.
This is one selected call edge, not a complete caller census.

RDI points to optional-old output, RSI to the four-word map, RDX to a 20-byte
key and RCX to the owned capacity/pointer/length value. The sentinel
`0x8000000000000000` selects tree storage. The compact words are capacity,
buffer, head and count; tree words after the sentinel are root, height and count.

- `0x2dbff5d..0x2dbff74` selects tree with **count <32**, before any key lookup.
  It clears the source root/count and collects owned rows through `0x2381be0`.
  The installed compact representation has head zero.
- Compact search calls `0x24c9000` at `0x2dc0120`. The conjunction of its miss
  result and **count >=64** at `0x2dc0125..0x2dc013b` promotes the existing rows
  through `0x23ae9a0` before inserting. A replacement at 64 stays compact.
- Compact hit computes the single-wrap physical index, strides 48-byte rows,
  and selects the descriptor at row+24. A miss calls insertion `0x24bda40`.
- Tree search reads the u16 count at node+0x1ee, compares 20-byte keys at
  node+0x110 in ascending order via memcmp, and descends children at
  node+0x1f0+8*index. A vacant entry reaches `0x26df210`.
- `0x2dc0502..0x2dc051d` moves the old three-word descriptor to output and
  installs the incoming descriptor. The old and new buffers are not copied.
  Successful vacant insertion writes only the absent sentinel to output.
- Conversion cleanup uses dying-next `0x24432e0`. Nonzero-capacity buffers
  pass pointer/capacity/zero to release slot `0x64df4a0 -> 0x635de30`.
  The native body includes restoration/unwind continuations and a final
  `_Unwind_Resume` PLT call at `0x2dc06cd`.

`comparison.json` retains all 19 call sites, direct destination FDE bounds and
hashes where present, memcmp/release/panic relocation bindings, and hashes of
opaque panic data. Panic data content is not interpreted. Complete bodies of
called collection helpers are authenticated by these hashes, **not proved by
this packet**. The earlier foundation comparisons are prior evidence, not new
byte credit. Allocator and panic/unwind closure remain open.

## Implementation and checks

The new MIT Rust function owns Strings and has no unsafe code. It performs the
observed pre-lookup demotion, sorted compact search and replacement/insertion,
miss-only promotion, then a real BTreeMap occupied/vacant operation. Valid
compact rows must have unique ascending keys; standard container invariants,
readable valid UTF-8 strings and normally returning allocation are assumed.
Public enum variants allow controlled compact/tree fixtures. Invalid native
memory is outside this contract.

The 26,362 test vectors compare complete sorted contents and returned old values
against an independent BTreeMap oracle. They cover lengths 0..65, varied wrapped
heads, every present/missing rank, tree lengths 0/1/30/31/32/33/63/64/65/128,
each key-byte position with high-bit values, and 4,096 sequential updates.
Pointer checks prove the authored operation transfers the incoming allocation
and returns the original allocation on replacement. Empty, short, long and
repeated strings confirm that admission belongs to the caller. Native code is
not invoked, so these are not differential runtime results.

41 manually specified instruction facts each reject an independent one-byte
corruption, bypassing whole-image and body-hash checks. These controls cover
representation selection, thresholds and conjunctions, compact addressing,
tree traversal, transfer stores and direct callee destinations. They are not
an exhaustive proof of all original instructions.

Two fresh objects use `--edition=2024 --crate-type=lib -C opt-level=3
-C overflow-checks=yes -C codegen-units=1` and match byte for byte. Path remapping
is the only source-path adjustment. Complete source STT_FUNC extent is **10,208
bytes**, versus **1,954** original; there is no aligned percentage, truncation,
padding, normalization or raw-equality claim. `candidate.hex` is the unmodified
compiler function; all 124 of its actual relocation records are retained.
Different inlining, CFG, alloc helpers and cleanup mean these relocations are
not paired with original calls. Original Rust type names/layout provenance,
compiler flags, allocator ABI and unwind equivalence remain unresolved.

## Results and limitations

Packet replay, existing crate debug/release tests and replay from a
second path passed. The existing crate tests are regression checks; the 26,362
new upsert vectors execute through the packet harness. `validation.txt` retains concise output. An initial test
harness failed to compile because it used `String::as_ptr` as an associated
function; changing it to a closure resolved the error and all checks were rerun.
A bounded redundant fetch timed out (exit 124); the initial required fetch
succeeded and created the clean round-8 branch. No fetch failure was treated as
a successful freshness check.

On resumption, `make doctor verify` failed with `Packet file digest mismatch:
src/node115-display-name-state/lib.rs`: the unfinished module export changed a
file pinned by the earlier state packet. The export was removed and the new
module compiled with a packet-local harness, preserving all prior evidence.
This changes optimization context: the original unfinished 5,698-byte /
73-relocation candidate became 10,208 bytes / 124 relocations. Both are
unequal-extent results; the retained comparison is the final harness only.

No inventory/literal interpretation changed, so `make reproduce` was not needed.
Full suite/catalogue verification and publication remain with the coordinator.
No gate change is requested. This is complete normal-return upsert logic over
owned standard collections, not an integrated native-ABI map or full handler
identity. Next: compare the concrete collection-builder and vacant-entry bodies
emitted for this specialization, then resolve inlining and allocator differences
before attempting an upsert identity claim.

## Resumed verification and freshness

Final `make doctor verify` passed, authenticating 10,061 manifests / 72,974
entries (2,651 grandfathered missing historical rows). `git diff --check`,
manifest hashes, root replay, relocated replay, and existing crate debug/release
checks passed. No prior packet or existing library source changed.

A fresh `timeout 45 git fetch origin main` returned 124 without diagnostics.
The initial unbounded fetch had not returned at the final inspection. The
available upstream tip inspected was `2fae3d571`; it has no upsert module or
registered `0x2dbff30` comparison. No duplicate packet/module commit appears in
available local branches. Freshness beyond that tip is unconfirmed; coordinator
must recheck overlap before publication. No push, rebase or merge was performed.
