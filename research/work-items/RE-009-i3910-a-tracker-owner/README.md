# RE-009 / Issue #3910 — snapshot tracker owner

Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base f6676f96dc. Static ELF VAs. No captured program or linked probe ran.

## Evidence

Do the record field and the enclosing tracker destroy the same map?
The [slot 32 bindings](../RE-009-i3910-a-tracker-name/records.json)
select a 56-byte owner via 0x644b6b8 and a 32-byte field via 0x643dfb0.
The visitor 0x26684d0 visits offsets 0, 56, 24. The constructor at
0x2668470 builds three slots. At 0x26304d0 and 0x26304db the runner
rejects a leaf with 1 or the wrong count with 3. Its three visit calls
at 0x2630537, 0x26305ba and 0x2630627 stop on any value other than 4.
The Rust implementation in `src/node115-db/src/tracker.rs` joins
the name and zero-sized marker to a generic records input. Rust tests
verify early rejection, reuse after partial failure and visit order.

At 0x2c904c6 the owner frees name storage if allocated. Negating the
qword at +24 branches on signed overflow. The minimum value selects
tree cleanup at 0x2472a10 with the pointer at +32. Other values select
the ring at +24 via 0x24fc440. Both normal and exceptional releases
use capacity times 272. The field destructor at 0x2931060 selects the
same two destinations. The probe uses the integrated node115-base
L1Map with a unit key. The 272-byte record has an optional payload
followed by a map at +240, consistent with the check against 134 at
0x24afeac, access at 0x24afebe, and 304-byte inner stride at 0x24aff2c.
Payload variants in probe.rs model ownership and size only. They are
not a recovered schema.

## Independent comparison

| Target FDE | Bytes | Raw equal | Equal outside fields | New credit |
| --- | ---: | ---: | ---: | --- |
| 0x2c904b0 | 136 | 114 | 112/112 | rust-core |
| 0x2931060 | 108 | 90 | 88/88 | none |
| 0x2472a10 | 201 | 183 | 177/177 | none |
| 0x24fc440 | 281 | 250 | 245/245 | none |

Only the tracker drop is new. Its three allocator references go via
0x64df4a0 to _rjem_sdallocx, with the two collection drops above and
_Unwind_Resume through 0x63f0a50. The [linked excerpts](rebuilt.hex)
are unmodified. [Records](records.json) bind each four-byte PLT32 or
GOTPCREL field and check CFI instructions without terminal padding and
LSDA through the type table base. The ownership-only probe initially
inlined row cleanup into the tree drop (383 bytes). Retaining normal
map entry and insertion operations produced the separate calls above.

Tree and ring row drops are different destinations, 0x2431960 and
0x24afea0 respectively. Their Rust counterparts measure 179 bytes
against 276 each. dying_next measures 958 against 938. The 93-byte
DropGuard and 103-byte Dropper have equal extents only. None of these
descendants is credited. Next resolve the two payload drop callees
0x24385a0 and 0x24b47e0 separately. Storage identity stays open.

## Reproduce

Python 3.12 and rustc 1.95.0 on Linux x86-64. The edition 2021 probe
uses ThinLTO, opt-level 3, 16 codegen units, checked overflow,
tikv-jemallocator 0.6.0 and --emit-relocs. Run from repository root.
[Offline log](offline.log) includes a repeat build, independent archive
comparison, all 726 one-bit controls and crossed destination tests.

```sh
p=research/work-items/RE-009-i3910-a-tracker-owner
(cd "$p" && sha256sum -c MANIFEST.sha256)
export CARGO_HOME=$PWD/work/storage-a/empty CARGO_TARGET_DIR=$PWD/work/storage-a/snapshot-vectors
for m in src/node115-db "$p"; do
  cargo +1.95.0 test --offline --locked --manifest-path "$m/Cargo.toml" -- --test-threads=1
done
python3 -B "$p/verify_owner.py"
python3 -B -m unittest discover -s tests -p 'test_storage_a_*115.py' -v
python3 tools/byte_window_overlaps.py
```
