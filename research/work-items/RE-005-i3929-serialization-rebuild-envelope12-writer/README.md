# RE-005 #3929: twelve-tag vector writer and byte-length branch

- Component: serialization; worker 4, round 7. No gate change.
- Target: Linux x86-64 hl-node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base: `2d65fbbc2e27abef5b81df19bac953bd982b7eb6`.
- Pre-commit fetch: `ee38fbde8dec62a8a014d28f7267553dfddc16a7`; no incoming
  change to the owned Rust file or packet. No merge, rebase or push.
- Complete observed FDE: ELF VA `0x542cc40..0x542cfc0`, **896 bytes**.
- Claim: new independently authored wire projection; full compiler candidate
  comparison remains **extent-mismatch**, not identity.

## Selection and provenance

The current seed catalogue has no inferred seeds. The serialization inventory,
caller-frontier census, current byte registries, Rust sources and packet README
searches were checked. The census lists this writer but supplies no recovery.
`RE-005-node115-serialization-enum-size-encoders` implements its **size-counting**
twin at `0x542cfc0`, not this vector writer. Prior worker commits cover the
octet/flag frame, two-pass sequence, Body9 and three-block writer; none is repeated.
`forward.rs` is distinct from those pending patches' files.

Production Rust is added to the existing `src/bincode-fork/src/forward.rs`.
No new dependency, crate, registry entry or generated-file change is needed.
`model.rs` and `probe.rs` reuse MIT reconstruction code from the enum-size-encoders
packet at the base revision, with the writer independently changed to a real
`Vec<u8>`. Its three opaque callees remain explicitly labeled interface stand-ins.
No inferred proprietary source or target bytes are used as implementation.

## Observations

`target.asm` preserves complete instruction bytes. `observations.json` records
actual FDE extents, all direct CFG branches, 12 jump-table arms, constants,
21 call edges, full helper hashes, and one incoming xref validated by decoding
its complete containing FDE. The table at `0x924120` contains 12 signed relative
32-bit entries; every destination is an instruction boundary. Constants encode
exactly tags 0 through 11. No invalid-native-discriminant behavior is inferred.

| Tag | Writes after the u32 tag |
| --- | --- |
| 0 | Delegate pointer at record+8 to `0x581f160` |
| 1 | u64 byte count, followed by exactly that many raw bytes |
| 2 | u64 at +40, raw32 at +8, then slice writer `0x4fb5fb0` using pointer/count at +48/+56 |
| 3 | u64 at +40, raw32 at +8 |
| 4 | Delegate pointer at +8 to `0x4e09fe0` |
| 5–8 | No payload |
| 9–10 | u64 at +8, raw32 through the pointer at +16 |
| 11 | Exactly eight raw bytes from +8 |

Tag 1 follows two ownership indirections, loads length at allocation+32 and
pointer at +24, calls u64 writer `0x5822910`, reserves only when available
capacity is smaller than length, skips memcpy for zero length, and increments
length only after the copy. Its sole indirect call uses `0x64df508`, an actual
`R_X86_64_GLOB_DAT` relocation to `memcpy`. Tag 11 reserves eight bytes and copies
bits without interpretation. Both reserve paths reach `0x5963a10`.

`fixed32.asm` independently confirms the complete 120-byte helper at `0x5822260`
copies 32 bytes without a length prefix. All helper FDE digests are retained.
The nested slice helper has a count prefix and stride 432; its internal row
schema is delegated, not reimplemented here. Existing evidence is in
`RE-005-node115-serialization-block-record-writers`.

Every fallible helper is checked for success discriminant 8; errors skip all
later writes. A successful return sets discriminant 8. Caller `0x58230c0..0x5823207`
calls the size twin at `0x58230fb`, then this writer at `0x582317a`. This establishes
the actual sizing/writing dependency, not complete caller identity.

## Rust recovery and comparison

`Envelope12<A, B, R>` uses descriptive numbered variants and borrowed values.
A and B supply the two nested body encoders; R supplies row encoding. It recovers
all twelve outer write sequences, including length prefixes and error ordering,
under standard little-endian varint configuration. Generic leaf fixtures test
routing and order only: they do not validate native nested schemas. Borrowed
storage deliberately makes no boxed/Arc layout claim. Other configurations,
allocation failure behavior, native result layout and node integration are open.

The separate native-layout candidate builds twice with rustc 1.95.0, edition
2021, opt-level=3, checked arithmetic, ThinLTO and four CGUs. Both produce the
same **881-byte** full body and **34 relocation records**. The target is 896 bytes.
`compiled.hex` is the unchanged compiler section; `comparison.json` retains
all relocation types, offsets, addends and symbols. All **21 compiler call edges**
map in order to the target callees, including memcpy and both reserve calls.
This is interface correspondence; the three stand-in callee bodies are not
validated implementations. Constants/jump-table relocations are retained but
not placed. No masks, truncation, padding or aligned-byte credit are used.
Raw equality is false. Production borrowed-layout code is not the native-layout
candidate and is not credited with its compiler comparison.

## Reproduce and results

From repository root; only authored host checks execute:

```sh
make doctor verify > work/round7-4-doctor-verify.log 2>&1
make reproduce > work/envelope12-writer/reproduce.log 2>&1
python3 -B research/work-items/RE-005-i3929-serialization-rebuild-envelope12-writer/replay.py
CARGO_BUILD_JOBS=2 CARGO_TARGET_DIR=work/envelope12-writer/cargo \
  cargo +1.95.0 test --offline --locked --manifest-path src/bincode-fork/Cargo.toml \
  --test forward --test forward_status
```

Replay needs pinned rustc 1.95.0, GNU readelf, Python, Capstone and pyelftools;
versions are in `validation.json`. No-argument replay compares retained records
and writes transient outputs only under ignored `work/`. Builds are sequential,
with Cargo restricted to two jobs. `--write` is an explicit evidence regeneration
mode, not required for replay.

- Debug and release: **71 literal wire fixtures and 291 write-failure controls
  each**, covering all tags; scalar boundaries 250/251, 65535/65536, 2^32 and
  usize::MAX; empty and nonempty bytes/rows; lengths through 65536; raw8 bit patterns.
- **36 static corruptions** rejected (12 instruction anchors, 12 table entries,
  12 tag constants), plus **5 compiled production mutations** (wrong tag,
  omitted length, reversed fields, ignored error, truncated raw8).
- Four existing forward/forward-status regression tests pass.
- `make doctor verify`, `make reproduce`, and final `make verify` pass. Full suite/catalogue remains
  the coordinator's responsibility. The packet log retains offline output.
- During development an initial build found no generic slice Encode impl;
  explicit count-plus-row iteration fixed it. The first fixture compile found
  a closure lifetime error, fixed by using a local macro. Neither was bypassed.

No target execution, emulation, network protocol activity or whole-node identity
claim. Next: resolve the 15-byte compiler extent difference and replace the
candidate's nested interface stand-ins with independently validated callees;
then qualify data placement, allocation, unwind and native layout before crediting
this function's identity.
