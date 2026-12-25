# RE-009 #3910 • Checkpoint markers, shard paths and archive errors

Linux x86-64 node #115 only. `artifacts/node/115/hl-node` SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static work at `7f21f18d2f99514a8d8d5c84635931ecb883bada`. All nine
registrations still used the same prior evidence and the Storage owner
at `24682538374f3ea86f93c0a5b09626a5f58a2213`. No new intervals.

## Results

The five DB functions match all 1,608 bytes after placement. Four other
registered Storage bodies have conflicting ownership evidence. The three
MessagePack wrappers retain nine conditional four-byte fields in total.
The validator/IP formatter has no remaining mask.

| ELF start | Role | Bytes | Raw equal | Bound equal | Fields placed | FDE | LSDA |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 0x1692ca0 | DbHub checkpoint shard | 841 | 692 | 841 | 39/39 | 84 | 80 |
| 0x16940b0 | ReaderError Display | 297 | 243 | 297 | 16/16 | 48 | 0 |
| 0x1696b10 | Publish completion marker | 128 | 107 | 128 | 6/6 | 60 | 16 |
| 0x1696db0 | RocksDbShard Display | 78 | 54 | 78 | 6/6 | 20 | 0 |
| 0x1698c00 | RocksDB checkpoint | 264 | 220 | 264 | 11/11 | 56 | 20 |
| 0x25eaba0 | MessagePack write error Debug | 326 | 291 | 315 | 6/9 | 68 | 0 |
| 0x3d525a0 | MessagePack write error Debug | 326 | 292 | 316 | 6/9 | 68 | 0 |
| 0x57d0ec0 | MessagePack write error Debug | 326 | 291 | 314 | 6/9 | 68 | 0 |
| 0x5a2ee00 | Validator/IP argument Display | 61 | 50 | 61 | 3/3 | 24 | 0 |
| **Total** | | **2,647** | **2,240** | **2,614** | **99/108** | **496** | **116** |

[records.json](records.json) contains per-field symbol, type, addend,
predicted base, effective operand, GOT recipient and conditional status.
[placed.bin](placed.bin) concatenates the conservative outputs in table
order. `source_offset` is in bytes. `relocations` lists only the remaining
masks. All 2,611 unmasked bytes agree. Three residual bytes happen to be
zero on both sides. Including the conditional assignments yields 2,647
equal bytes, SHA-256
`e9d8e6ad0833ee1d023668a383bed98965d28ce3330a0bbbfc6c1db84bb4a99a`.
The raw bodies independently reproduce the preceding wave 4, 5, 6 and 9
objects. The previous wave 3 IP body already placed +0x34 and matched
53 bytes. Prior packet paths and offsets are in the records.

## Method and provenance

[checkpoint.rs](checkpoint.rs), [base.rs](base.rs) and [retain.rs](retain.rs)
adapt the repository's clean-room [checkpoint](../RE-009-node115-storage-abci-logic-wave2-byte-matches/)
and [marker](../RE-009-node115-storage-abci-logic-byte-matches/) experiments.
The hub now calls the actual private checkpoint probe. Both publish paths
share a track_caller site. Retaining an alternative removal tag keeps its
ABI visible. The black_box functions supply opaque call or unwind boundaries.
The helper implementations, LazyLock value, native database execution and
runtime logging behavior remain outside the result.

[objects.py](objects.py) selects whole post-ThinLTO functions and resolves
compiler data across codegen units. [objects.json](objects.json) preserves
their original section bytes, relocations, nested records, callback bodies
and exception sections. [image.py](image.py) checks the input digest and
erases the nine comparison ranges before the search. [bindings.py](bindings.py)
uses only the remaining image, the probe and disjoint symbols. [anchors.json](anchors.json)
pins 32 existing record IDs, labels, evidence paths and target hashes.
[verify.py](verify.py) checks each exterior FDE, applies PC32, PLT32 or
GOTPCREL as S + A - P, and finishes the predictions before reopening the
comparison ranges. The two +20 addends for the Once state refer to the
same base as the -4 addend for the cell. Every decoded direct call and
RIP-relative operand is then checked against the independent field list.
See [disassembly.log](disassembly.log), [witnesses.json](witnesses.json)
and [offline.log](offline.log).

The witnesses record exterior instruction addresses with their containing
FDE, bytes, mnemonic, operands and destination. The reference scan covers
direct rel32 calls and jumps, ordinary REX RIP-relative LEA/MOV forms and
FF 15/25 references at decoded instruction boundaries, plus dynamic slots.
It cannot exclude other indirect users. These are assignments within the
observed #115 layout. They do not recover the complete linker map.

## DB evidence

* 0x1692ff0+0x15e and 0x38c2e00+0x311 call the hub. Two restore sequences
  in 0x44681e0 use 0x1699c10 for the slice, the shard GOT slot
  0x64e2078, slash template 0x43aa84 and format_inner. The first trial
  selected the other slice adapter 0x15ebba0 from the completion-marker
  template and missed all four bytes at +0x11c. 0x1696b90 references the
  names through 0x6408c50 and their lengths through 0x47b450. Names in
  discriminant order are Exchange, Rpc and EvmState. The shard name and
  both callers support Storage despite the historical exchange record ID.
* Three independent callers at 0x2ad7140, 0x2cad9b0 and 0x44681e0 agree on
  marker renderer 0x1696b90, Location 0x63fc108 (base/src/fu.rs 256:23)
  and writer slot 0x64e09e0 to 0x1505a50. 0x5a64aa0+0x4b95 calls the
  marker publisher through 0x64e20c8. 0x15024a0 supplies the mkdir and
  ensure_dirs diagnostic pair. 0x1502770 independently supplies is_dir,
  remove_dir and retry routine 0x1561530.
* 0x1692ff0 and 0x1696780 independently identify the Once state, cell,
  closure vtable and std/src/sync/once.rs 219:20 record. The three
  contiguous db/src/db_hub.rs Locations are ordered 62:41, 66:14 and
  68:14 by directory, Option lookup and checkpoint failure. The Rust
  sources emit different file names and coordinates. Those source records
  are layout witnesses only. The selected file/line records come from
  dynamic references to the unique path, independent of the hub fields.
  The result panic literal follows the final mem-table property name.
  The 0x6408a10 Debug table pairs an eight-byte anyhow drop routine and
  0x1457040, which reaches ErrorImpl::debug.
* The vendor checkpoint methods at 0x1697060 and 0x1696e00 call
  rocksdb_checkpoint_object_create and rocksdb_checkpoint_create. The
  destructor slot targets 0x5d34370. The 100-byte anyhow conversion has
  one matching disjoint FDE, 0x1696120. It captures a backtrace, invokes
  the 167-byte construct helper 0x1696070 and has allocator and unwind
  edges. The vtable at 0x6408ba0 has six executable methods. The same
  conversion shape was previously obtained with Adhoc<String>. The
  checkpoint path and Rust input support a RocksDB error with a String
  payload, without proving the type name from the shared machine code.

## ReaderError and the Join correction

[readers.rs](readers.rs) tests the earlier production model from
`src/node115-db/archive-block/async_reader.rs` SHA-256
`4532c2a101ec969423b719f1b13bea77cfd0a69db1edde692200561c0e493da7`.
No replay depends on that file. The relative table follows the panic
message at 0x47b390 after four-byte alignment. Rebuilding its five PC32
entries gives +0x1b, +0xf3, +0x87, +0xbd and +0x51 in tag order.
The adapter 0x1725fe0 jumps through 0x64e2088. Five unique compact format
strings agree with the emitted literals.

The earlier and corrected models both emit the same unplaced 297 bytes.
Tag 2's +0x96 callback is decisive. The earlier `{error}` uses a nine-byte
Display adapter. `{:?}` on the error emits a 12-byte Debug adapter with
two dereferences. Its jump at 0x1695cd6 uses 0x64dfc18 to anyhow 1.0.86
ErrorImpl::debug at 0x14566a0. The same GOT entry is reached from
0x1457040. The correction is the Join formatting change to `{error:?}`.

After erasing the nine ranges, the compatible Debug, unsigned decimal and
String-shaped callback families each have just one copy with no visible
reference under the bounded scan. These are 0x1695cd0, 0x1699b10 and
0x1698d10. The decimal formatter sits immediately before the restore
slice adapter and uses the decimal pairs and pad_integral. The last
String-shaped copy follows 0x1698c00 at the next aligned entry. Two
disjoint directory and restore references select the other String
formatter 0x1696d50. This infers the tag 3 and tag 4 assignments from
the disjoint copies and code neighborhood. Tag 3 uses a String newtype
in the probe to emit a distinct callback. Its 23 bytes and pad call are
identical to those of the tag 4 String formatter. A production type
change is not established by that distinction.

## Ownership conflicts

The three 326-byte Debug wrappers are core reference adapters for vendored
rmp::encode::ValueWriteError with std::io::Error payload. Treat these as
foundation dependency code. The Rust rmp-serde 1.3.0 encode::Error
formatter yields a 796-byte parent matching seven disjoint FDEs. Both
InvalidValueWrite arms at each parent call one child, at +0x98 and
+0x2cf. The replay checks their dispatch tables, all literals, PadAdapter
methods and both other payload paths. A competing database error with two
String payloads emits identical primary bytes, but its 20-byte inner
adapter jumps to str Debug. The rmp 0.8.15 child emits a nine-byte adapter
to std I/O repr_bitpacked Debug, via 0x64e1878 to 0x5ca7ea0.

| Child | Caller starts | Marker literal | I/O adapter |
| --- | --- | --- | --- |
| 0x25eaba0 | 0x26e1980 | 0x5f25f2 | 0x24a7830 |
| 0x3d525a0 | 0x3713ab0, 0x3915460, 0x3d17ca0, 0x43021e0 | 0x7bd730 | 0x46dcf90 |
| 0x57d0ec0 | 0x4e00bf0, 0x4ecced0 | 0x93657e | 0x56161a0 |

The aligned 16-byte InvalidDataWrite constant at 0x451bf0 is distinct
from seven substrings spanning InvalidData and WriteZero. Parent
punctuation references agree across all seven callers. Three copies of
InvalidMarkerWrite and eight equivalent I/O adapters remain. Selecting
the marker nearest the parent's InvalidValueWrite literal and the I/O
adapter nearest the parent's slice Debug adapter predicts all nine
fields. The first I/O adapter also has a separate Io arm in 0x26a08a0.
The other two have no visible users after redaction. These pairings rely
on proximity. Keep +0x4c, +0x96 and +0xfc masked in **each** child.

At 0x5aa8864 the validator mismatch formatter passes 0x5a2ee00 for the
middle argument. Offsets 1, 21 and 25 delimit a 20-byte ID, a four-byte
address and an optional peer. The third argument's Some path reaches
the NodeIp formatter at 0x5a2d200. The validator/IP literal is at
0x44c01f. The probe emits a 58-byte by-value formatter and the 61-byte
reference formatter using the same IPv4 callback. Exactly one disjoint
by-value formatter matches that pair, 0x15b0bf0, also used by ABCI stream
and home-node diagnostics. Its callback 0x15b8aa0 reaches Ipv4Addr
Display via 0x64e1068. The initial nearest-copy choice 0x50d8c80 failed
at +0x16. The directory callback fails too. The consensus caller and
shared network value support a shared IP formatting adapter outside
Storage. The concrete source type and component boundary remain inferred.

## Exceptions, controls and reproduction

Each FDE comes from the compiler's .rela.eh_frame reference. The nearest
following exception-bearing sibling supplies the next LSDA address.
Subtracting the emitted table length predicts 0x18cdcc, 0x18cfe4 and
0x18d100. All 116 bytes agree. Disjoint FDEs fix the two shared CIEs.
The personality slot points to rust_eh_personality at 0x5cad7b0. Four
objects have four extra trailing zero padding bytes, the shard and three
rmp wrappers. The replay rounds their CFI programs to four-byte alignment
and updates the length. No instruction differences remain.

On Linux x86-64 use rustc 1.95.0, Python 3.12.3, pyelftools 0.33 and
Capstone 5.0.7. From repository root run the following.

```sh
P=research/work-items/RE-009-i3910-db-markers
(cd "$P" && sha256sum -c MANIFEST.sha256)
mkdir -p work
B=$(mktemp -d "$PWD/work/db-markers.XXXXXXXX")
nice -n 19 bash "$P/build.sh" "$PWD" "$B"
nice -n 19 python3 -OB "$P/verify.py" --build "$B"
nice -n 19 python3 -OB "$P/verify.py"
```

[build.sh](build.sh) compiles vendored Rust sources serially, running only
the vendored serde build scripts for generated modules. The compiler uses
ThinLTO, 16 codegen units for probes, overflow checks and a no-op final
linker. No captured code runs. Two clean extractions were identical.
For new build paths only crate hashes, anonymous symbol prefixes and LLVM
numeric suffixes are normalized in metadata. The tests shift every one
of 108 fields and each base PC, truncate each comparison, flip a bit in
all 2,647 target bytes, and reject 736 mutations to compiler CFI, CIE and
LSDA bytes. Exactly 36 target flips fall inside the declared masks.

This packet adds no registry rows. It tests bounded binary identity and
ownership, leaving the Storage denominator, external callees, opaque
helper behavior, complete dispatch ownership and whole-node gates open.
