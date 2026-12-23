# RE-006 #3915 orderbook 09 · ring growth at the ownership boundary

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base `7f21f18d2f99514a8d8d5c84635931ecb883bada`. Static offline comparison only.
Changes confined to this packet (verifier, two logs, README and manifest).

## Result and scope

The registered 152-byte VecDeque grow and 233-byte finish_grow already have full
matches. The assigned crate has one no_std unit with sysroot alloc, no external
crates. Its plan_full and grow_full model successful full-ring moves on initialized
rows. node115-orderbook reexports it. The tests cover 8,256 nonempty small
states, tie, overflow, empty and append. That model initializes spare bytes and
does not implement native cleanup. The new comparison uses the existing independent
RE-006-node115-orderbook-ws-thinlto harness (l1/src/insert.rs and link.rs,
workspace release ThinLTO and locked dependencies including jemalloc).

| Candidate rest VA | Compiled rest hash suffix | Slab link | FDE | LSDA |
|---|---|---|---|---|
| 0x5911890 | 9e38bbc83af7e138 | 0x58df360 | 0x138a8ec | 0x3d802c |
| 0x5911b30 | 375072deffb64bbb | 0x58df790 | 0x138a980 | 0x3d8048 |

Each unplaced object matches 601/663 bytes. All 62 differences per caller
are explained by 18 four-byte ELF fields (10 field bytes already equal).
Comparison after placement gives 1326/1326 text bytes with zero masked bytes,
296/296 FDE bytes and 56/56 language-specific exception table bytes.
These are existing windows for coordinator review, zero new text extent.
No registry or gate changes. Original windows.json records the same compiled
rest symbol twice because unplaced text is identical. Using that symbol's
link relocation for both would give the wrong first event instance.

## Observations

In both FDEs +0x1fb skips growth when length differs from capacity.
+0x204 calls through GOT 0x64e27a8 to 0x455df30. The helper calls grow_one
through 0x64ea738 and has a memcpy tail exit. Return reloads both fields
before +0x212. Full disassembly traversal verifies local jump boundaries.

The two compiler LSDAs independently reproduce the following half-open call
ranges relative to each rest start, all with action zero.

* [108,237) and [601,638) dispatch to +640, including level lookup, refresh,
  range construction, next and unwrap failure.
* [237,601) covers both slab links, priority insertion and ring growth without
  a local landing pad. [638,663) also has none.

The pad advances r12 by 32, calls 0x5957f70 and resumes unwinding via PLT.
This supports an ownership handoff before growth. It establishes no local
second order drop on that edge. It does not establish whether a specific
allocator failure unwinds, aborts or can be induced, nor prove rollback.

## Prediction and controls

The script freezes both plans before reading either caller's instruction
fields. It compares every gap literally and each PC32, PLT32 or GOTPCREL
field to destination plus ELF addend minus field VA. No machine code is
modified. offline.log records object and target hex, relocations, xrefs,
raw difference offsets, unwind bytes and rejected controls.

* Match each referenced link section by SHA-256 against the registered link
  object bodies. Pair by registered event order. For the modelled entry and
  or_default boundaries, select the two 970-byte layout instances nearest
  the two 599-byte defaults from four entry candidates, then pair in address
  order. This is a tested placement hypothesis, not unique type recovery.
  Priority range, next, insert, drop and grow use disjoint registered helpers
  checked against actual FDE ranges. Both link peers call the same drop.
* Removal FDE 0x58e1400 supplies refresh and the unwrap literal, Debug vtable
  and level location. Check the literal against compiler data, the size-zero
  align-one vtable against TryFromIntError formatting, and both paths against
  relocated file/line/column records. There are two 537:45 records. The
  neighboring 593:43 and 597:54 references from 0x590da50 select one copy.
  Three indirect jumps in that peer remain unresolved. Compiler source
  locations are mapped by role to original source coordinates. Dynamic
  relocations provide GOT and PLT slots.
* Work backwards from the next FDE (0x5911dd0) and its LSDA by compiler
  record sizes. Use its shared CIE and check the object CIE layout except
  the personality pointer, outside the count. Predict CIE delta and both
  PC32 fields per FDE. Verify against .eh_frame_hdr and .eh_frame.
* Each instance rejects a sibling link, wrong map entry, shifted LSDA
  pointer and a same-size, parseable corrupt LSDA adding cleanup to growth.
  The latter consumes one padding byte to encode the two-byte landing pad.
  Initial uniqueness assumptions for source locations and entry layouts
  failed as described above. No complete callee or whole-node identity claim.

## Replay from repository root

Prerequisites are rustc 1.95.0, Capstone 5.0.7 and pyelftools 0.32. Initial
offline build lacked indexmap. The locked fetch supplied indexmap 2.5.0 and
hashbrown 0.14.5. Omit fetch on a populated cache.

```sh
make doctor
make verify
cargo +1.95.0 fetch --manifest-path research/work-items/RE-006-node115-orderbook-ws-thinlto/harness/Cargo.toml --locked --target x86_64-unknown-linux-gnu
cargo +1.95.0 test --offline --locked -j2 --release --manifest-path src/node115-order-ring-growth/Cargo.toml --target-dir work/rg9 -- --test-threads=1
p=research/work-items/RE-006-node115-part-orderbook-09-proof
python3 "$p/verify.py" >work/replay9
cmp work/replay9 "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Doctor and verify passed on base (39 imported files, 15,081 manifests).
rust.log records five passes. The verifier sets RUSTFLAGS=-C save-temps and
CARGO_TARGET_DIR=work/ob9 for its logged locked offline build. No captured
code executed. Full suite and integration review remain with coordinator.
