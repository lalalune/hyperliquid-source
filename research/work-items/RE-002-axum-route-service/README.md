# RE-002 · Axum route construction and cleanup

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation / vendored-crates, #3929 and #11387. Base 1f34a6a0e3.
Does a single public Tower/Axum service explain the two old pin-project-lite
partial candidates and the 40-byte service of RE-006-i3915-service-bracket?

## Reproduce

From the repository root with the locked crates cached, rustc 1.95.0
(59807616e, LLVM 22.1.2), Python 3.12.3 and pyelftools 0.33, run

```sh
p=research/work-items/RE-002-axum-route-service
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh"
python3 "$p/compare_route.py" >work/axum-route-115/replay
diff -u "$p/offline.log" work/axum-route-115/replay
python3 "$p/register.py"
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

For initial generation use `compare_route.py --write`, `register.py --apply`
and `make catalogue`. Two separate Cargo target directories each build six
variants offline. The binary driver
retains a function pointer and selects tikv-jemallocator 0.6.0. Only compiler
objects are inspected. No node, visor or probe executable is run.

The independent MIT harness instantiates Tower 0.4.13 util and Axum 0.6.20
with json and tokio, without Axum defaults. Hyper 0.14.29, Tokio 1.53.1,
futures-util and futures-channel 0.3.31, http 0.2.12 and bytes 1.11.1
are pinned. Published dependencies keep their licenses. This is a probe
lock only. Release opt-level 3, overflow checks, ThinLTO, one route library
codegen unit and four driver units are reproduction settings. The boxed
service boundary is deliberately kept out of line. The response adapter follows Axum 0.6.20 src/routing/route.rs Route::new.
The field shapes are
inferred from the clone and release operations, with RE-015 info-api
identity batches 9 and 10 supplying the request and closure leads. The
payload, response and actual application logic remain stand-ins.

## Evidence

All addresses are ELF VAs. Each row spans one complete .text FDE and one
whole STT_FUNC. Both builds give identical records and unmodified source
bodies. The comparator masks only four-byte PC32, PLT32 or GOTPCREL fields
at object relocations with zero operands. It resolves the corresponding
#115 destinations separately. CFI agrees after trimming terminal zero
padding. The LSDA bytes agree over each emitted object table.

| VA | Role inferred from object and references | Bytes | Raw equal | Equal outside relocations |
|---|---|---:|---:|---:|
| 0x2dd6b50 | boxed service constructor | 127 | 104 | 103/103 |
| 0x2e33360 | CloneService::clone_box | 172 | 148 | 148/148 |
| 0x2e4c860 | MapFuture::call with MapResponse | 347 | 291 | 291/291 |
| 0x2df3380 | MapFuture of HandlerService drop | 84 | 64 | 64/64 |
| 0x2dfa5b0 | handler closure drop | 84 | 64 | 64/64 |

Five distinct addresses, 671/814 bytes raw, 670/670 fixed, 36 fields.
None is raw-equal. The last two are one identical object byte pattern under
two distinct symbols. They replace existing HSE rows, each previously 58/84
raw with differences at +5,+6,+8..+11 outside the masks. Only 646 bytes
and three intervals are new. The original candidates are preserved.

* Both allocation paths request 40 bytes, load table 0x64513f8 and use
  0x2df3380 for cleanup. The source PC32 references agree on one table.
  Its header has size 40, alignment 8. The four absolute object relocations
  correspond to #115 RELATIVE entries at +0,+24,+32,+40 for the drop,
  ready 0x2e4c680 (31 c0 c3), call 0x2e4c860 and clone respectively.
* The call loads 0x6452f58 at 0x2e4c91b and 0x6452548 at 0x2e4c953.
  The compiled call references both matching table headers. The outer
  drop 0x2dfd210 matches 130/142 raw and 130/130 fixed. Its table also
  points to a five-byte jump 0x2cf1200 to 0x2b730f0. The object emits
  the 611-byte poll directly, 579 bytes raw and 579/579 fixed there.
  The Result::Ok reference at +202 reaches 0x2e06920, 66/66 raw.
  The inner table at +24 points to poll 0x2e3ed10. At 0x2e414ac it
  forms the address of the capture at +0x110, then calls 0x2dfa5b0 at
  0x2e414b3. The compiled poll also refers to the closure destructor,
  twice versus one call in the batch 10 comparison. Poll identity is open.
* Each drop calls 0x2ded680 on +8 and releases the leading handle on
  normal and cleanup paths via GOT 0x64e72f0. The shared drop matches
  120/148 raw, 120/120 fixed. Its third handle uses GOT 0x64e86b8.
  Both GOT slots resolve to 0x5a8d2d0. Two distinct zero-sized payload
  types compile to that same 30-byte Arc release, 26/26 fixed with
  sdallocx at 0x635de30. This supports the allocation size of 16 bytes.
  It cannot distinguish the payload names. No helper is registered again.

## Controls and limits

Moving the same state definitions into the route crate retains both
constructor and clone comparisons but shortens each drop to 78 bytes.
Declaring the chain byte after Shared retains both drops and the constructor
but produces a 177-byte clone. Thus matching an allocation path alone
does not identify its destructor. Each positive comparison rejects a
one-byte start shift, each single fixed-byte flip and each omitted relocation.
See records.json for source offsets, hashes, FDEs, operands, targets,
controls and the complete failed extents. bodies.bin also retains negatives.

The bare HandlerService (bare feature) gives a 348-byte call and
744/24-byte inner/outer futures. Applying map_response as in Axum
(small feature) gives 357 bytes and 744/32. The observed inner vtable
size and allocation are both 0x6e0. To test this specific layout we keep
135 u64s of opaque processing state live across a suspension in the
Json<String> handler. That yields a 1760-byte future and matches the call
including the +0x270 initial discriminant store. A 136-word control gives
1768 bytes and a 357-byte call. The word count is a fitted layout probe.
It gives no evidence for an array in the original request handler.

The first two shared slow paths remain 57/100 and 154/552 bytes by extent.
The inner drop is 1018/1039 and poll is 2995/10179. The outer poll
comparison does not reproduce its entry jump or close its own references.
The data tables are compared structurally only. No exact release exclusion,
first-party type identity, allocator or panic body identity, integrated
link, whole ELF or progress gate is claimed. Next test the batch 10
request type in place of the opaque state and compare 0x2e04bc0.

Registry: 0x2dd6b50 is counted by RE-002-i3929-p01-axum-into-route, which reached main first.
The record here is a second witness and is not registered.
