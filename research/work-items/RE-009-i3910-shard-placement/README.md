# RE-009 · #3910 · Can the six shard routes, five keys and one slot delete link without reading their bodies?

Storage, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The comparison covers twelve existing whole-function windows. Coordinates
are ELF virtual addresses and field offsets are decimal bytes. No gate requested.

## Evidence

**Proof of change.** [compiler.json](compiler.json) contains unlinked Rust
sections with RELA symbols, kinds and addends. [records.json](records.json)
records every predicted RIP destination, 82 disjoint instruction witnesses,
21 helper placements, exception bytes, independent bounds and negative
controls. The full [placed.bin](placed.bin) and [data.bin](data.bin)
come from those compiler inputs. Every byte is compared, with zero masks.

**Test results.** All 7,689 code bytes agree. Previous registrations at
`3ec973d625a1aced38545d4d46000651ed099323` agreed on 7,025 bytes before
masking. Placing all 281 fields adds 664 raw equal bytes and removes the
remaining 197 four-byte masks. Two previously masked fields in the EVM
suffix already held the correct values. No additional function is counted.

**Change types and runtime logs.** Non-UI. [build.log](build.log) retains
Linux compiler and fixture output, including earlier failed probes.
[offline.log](offline.log) is the deterministic static replay. No node,
visor, slot probe or captured code was run.

| Entry | Role | Unlinked equal | Prior equal | Placed equal | RELA | FDE VA + bytes | LSDA VA + bytes |
| --- | --- | ---: | ---: | ---: | ---: | --- | --- |
| 0x3d48680 | B256 + empty, EVM | 104 | 112 | 121 | 5 | 0x125b1e8 + 48 | 0x304ee0 + 16 |
| 0x3d4c6a0 | Slot delete | 226 | 226 | 282 | 15 | 0x125b6d4 + 56 | 0x305234 + 20 |
| 0x3d4c7c0 | Contracts, 48 | 912 | 968 | 1,056 | 37 | 0x125b70c + 84 | 0x305248 + 68 |
| 0x3d4cbe0 | Accounts, 36 | 912 | 968 | 1,056 | 37 | 0x125b760 + 84 | 0x30528c + 68 |
| 0x3d4d000 | Storage, 72 | 912 | 968 | 1,056 | 37 | 0x125b7b4 + 84 | 0x3052d0 + 68 |
| 0x57c4620 | Prefix + empty | 216 | 216 | 240 | 8 | 0x1376834 + 64 | 0x3cd804 + 20 |
| 0x57c4710 | Prefix + B256 | 300 | 300 | 345 | 15 | 0x1376874 + 72 | 0x3cd818 + 28 |
| 0x57c4870 | B256 + empty, RPC | 105 | 105 | 121 | 5 | 0x13768bc + 48 | 0x3cd834 + 16 |
| 0x57c48f0 | Big-endian u64 | 210 | 210 | 244 | 11 | 0x13768ec + 56 | 0x3cd844 + 24 |
| 0x57c58d0 | Transactions, 48 | 942 | 984 | 1,056 | 37 | 0x13769cc + 84 | 0x3cd90c + 68 |
| 0x57c5cf0 | Blocks, 32 | 942 | 984 | 1,056 | 37 | 0x1376a20 + 84 | 0x3cd950 + 68 |
| 0x57c6110 | Block numbers, 48 | 942 | 984 | 1,056 | 37 | 0x1376a74 + 84 | 0x3cd994 + 68 |
| **Total** | | **6,723** | **7,025** | **7,689** | **281** | **848** | **532** |

## Reproduce

Run at repository root. Use Linux x86-64, Python 3.12.3, pyelftools 0.33,
Capstone 5.0.7, rustc 1.95.0 (59807616e), Cargo 1.95.0, LLVM 22.1.2,
libclang 18, the C build tools for jemalloc and a populated offline Cargo
cache. Each build needs a separate fresh directory and one Cargo job.
For replay alone omit the loop.

```sh
set -eu
p=research/work-items/RE-009-i3910-shard-placement
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum -c "$p/inputs.sha256"
mkdir -p work
for tag in g h; do
    bash "$p/build.sh" "work/shard-$tag" >"work/shard-$tag.log" 2>&1
done
python3 -B "$p/replay.py" --self-test >work/shard-replay.log
cmp work/shard-replay.log "$p/offline.log"
```

The Linux runs used the three locked probes from
`7f21f18d2f99514a8d8d5c84635931ecb883bada` with the changed storage
library sources from `6f1628e49f4ed8b7069be7ae845d3c427ec3b7e0`.
[inputs.sha256](inputs.sha256) pins the direct probes, locked manifests,
key files, helpers and external evidence. Those 48 inputs agree at
`3ec973d625a1aced38545d4d46000651ed099323`.
[extract.py](extract.py) accepts only the saved object directory.
[replay.py](replay.py) takes no registry input. Use `--write` to regenerate
the three output files and `--shard work/proposed-storage-shard.json`
to emit a new data proposal without touching a registry.

## Implementation and comparison

[route.py](route.py) reproduces the existing
[router generic](../RE-009-node115-storage-shard-router-byte-matches/router.rs)
in a scratch tree. The previous build put both LazyLock accessors into one
unit, collapsing their two `once.rs` Locations. Moving the configuration
accessor to the existing writer crate gives separate relocations. The
known panic coordinate `db/src/db_hub.rs:51:18` constrains the scratch
file path, line and indexing column. These inputs come from the target.
The fixture checks all 29 kinds across four tree widths and four profiles
(464 routes), including initial ownership, shard choice, writer suppression
and cleanup in temporary homes. Entry widths are layout witnesses.
Original tree key and value types remain unknown.

[keys.rs](keys.rs) independently builds all four key forms using
[the prefix probe](../RE-009-node115-db-prefix-key/Cargo.toml) and real
tikv-jemallocator 0.6.0. The same suffix specialization serves both EVM and
RPC. Keys check a nonuniform 32-byte input, an empty prefix, byte order,
zero, u64::MAX and concatenation including an empty part. Only the receiver
prefix is required for these four bodies. The existing
[slot probe](../RE-009-node115-db-table-delete/src/main.rs) models the
second table's address followed by a big-endian 32-byte slot, plus the
prefix and empty suffix. It uses rocksdb 0.21.0 and generated C declarations
from the vendored librocksdb-sys 0.11.0+8.1.1 header. Unresolved C references
are allowed only for that static probe.

An exploratory build of the older RE-015 harness failed to find the
relocated C header. The key crate does not need it. Slot delete uses
its own original locked binding generator. A first synthetic HOME
containing `RpcMainnet2` triggered the directory guard. Each profile
now uses a fresh neutral path. An incomplete scratch copy also omitted
`rocksdb-checkpoint/retry.rs`. The clean builds include that input.

All three crates use release ThinLTO with overflow checks and saved
post-optimization objects. Each body spans a complete STT_FUNC and
section. The extractor removes Rust hashes and anonymous unit suffixes
from symbol labels while preserving distinct referents by index. The
object's CIE back-reference at FDE +4 varies with section order. It is
validated, logged in full for each build and canonicalized to zero in
the compiler record. Placement reconstructs it. No instruction or
compared frame byte is normalized away.

### How the bindings are inferred

Each emitted PC32, PLT32 or GOTPCREL field receives S + A − P. The RIP
target is S + A + 4, including five BUILD_MODE+24 uses per router.
The addends are −4 except for these +20 uses. Each four-byte call or
data operand is checked by decoding the enclosing instruction. The two repeated Once sites must agree on both vtable and
Location, and the configuration site must use a different pair.

* The constructors at 0x38c2690, 0x51cf360 and 0x5b57a00 supply selectors
  26–28 and 21–23, route entries and ownership transfers. The consumer
  drop's normal and unwind edges lead to the same tree. Observing its
  count offset `10 + 11 × width` selects the Rust monomorphization. All
  five distinct 849-byte tree drops compare using the separate
  [release packet](../RE-009-node115-pending-tree-release/README.md).
  The two 48-byte RPC owners both release through 0x524a160.
* 0x1692ff0 and 0x15474d0 supply lazy cells, Once tables and Locations.
  Each table's two methods compare completely (78 or 102 bytes), including
  the panic Location and both GOT edges. At 0x5b57a00 the separate
  `evm_block_and_receipts` writer supplies the daily and hourly slots,
  which resolve through RELATIVE entries to 0x1546700 and 0x1546000.
  These observations identify call destinations only.
* The two ordered DbKind prefix runs, their 58 RELATIVE slots, 29 Debug
  names, lengths and PC32 string references distinguish the formatter
  copies at 0x3d5ca00 and 0x57e9350. These tables are already examined
  by [the routing data packet](../RE-009-i3910-storage-routing-data/README.md).
  The all-pointer switch sections have no non-relocation bytes. They
  receive no separate credit here. Of eight matching table destructors,
  the nearest to both the unit's formatter and its vector-pair drop
  selects 0x3d545e0 or 0x57d79d0. Locality is an inference. Substituting
  any other matching destructor fails the body comparison. A raw
  displacement scan also suggested 0x29d2110 +72 for the EVM drop.
  The bytes sit inside a stack store at +70, so that lead was rejected.
* The Location following each independent `db_hub.rs:25:38` record
  matches the compiled `51:18` record. Two Rust collection diagnostic strings
  are inferred without reading them. At 0x7a0590 the previous literal is
  referenced by 0x38dbb60 +14 and the next by 0x38b5970 +435. At
  0x918714 a length-43 descriptor immediately before the 0x4e33ef0
  constructor's Location points to the left neighbor. 0x4e34320 +1971
  supplies the right neighbor. Both gaps fit the same 22-byte input
  section for BTreeMap indexing. 0x4524660 +914 also references the first.
* EVM readers 0x3d48700 and 0x3d48830 and RPC writers 0x57c49f0 and
  0x57c5120 bind the two concat and vector-drop pairs. Other readers
  distinguish prefix, B256 and big-endian height. The separately rebuilt
  key helpers at 0x3d47d20 and 0x3d47ec0 also compare. Slot delete +184
  uses the 365-byte DBCommon::write in the
  [batch packet](../RE-009-i3910-account-batch/README.md) supported by
  0x2a0e680. The batch packet's other record used the held-out delete
  and is excluded. Independent native placements supply the create,
  delete, count and destroy entries at 0x5d34a00, 0x5d34ac0, 0x5d34a40
  and 0x5d3a910. The replay checks their full code and unique GOT slots.
  The sysroot `format_inner` witness remains relocation-qualified.

### File-backed data and controls

The separate `.eh_frame_hdr` gives FDE addresses. Each group starts
after a disjoint descriptor and ends at a second disjoint frame with
the same CIE. The preceding LSDA header, type table terminator when
present and alignment give the first LSDA. Concatenating complete
compiler sections reaches the next LSDA for three groups.

| External functions bounding the run | FDE interval | LSDA interval |
| --- | --- | --- |
| 0x3d4c440 to 0x3d4d7f0 | [0x125b6d4, 0x125b808) | [0x305234, 0x305314) |
| 0x57c4420 to 0x57c49f0 | [0x1376834, 0x1376924) | [0x3cd804, 0x3cd85c) |
| 0x57c5120 to 0x57c6530 | [0x13769cc, 0x1376ac8) | [0x3cd90c, 0x3cd9d8) |

The exception data for 0x3d48680 is ambiguous. Three consecutive
identical 16-byte LSDAs fit between the preceding and following
functions. The B256 reader is second among slot, B256 and address.
That ordinal predicts the middle LSDA at 0x304ee0. The FDE confirms it
and both alternative pointers fail. The linker ordering rule remains
unknown, so the 48-byte FDE and 16-byte LSDA stay outside the proposal.
The shared 32-byte CIE at 0x103d604 is also excluded.

The proposed 24 data windows contain 800 FDE bytes, 516 LSDA bytes and
two 22-byte `rust-alloc` literals. Together they contribute 1,360 exact
bytes. No overlap was found in either registry at the comparison pin
(133,113 code and 128,374 data rows including inline entries). The loader
accepts all twelve text and twenty-four data windows with no masks.

The self-test replaces all 39 measured code, exception and literal spans
(9,145 bytes) together, first with zeros, then with 0xcc. Predictions
are identical. It rejects each low-bit flip, truncation, shifted span,
281 one-byte displacement changes, 108 alternative targets, missing FDE
fields, merged Once references, a swapped prefix, changed writer symbol
and additional controls listed in the replay log.

## Results and limitations

The 21 support helpers (6,741 bytes, 107 operands) verify placements
without additional text credit. The 12 functions are fully equal at
their selected VAs. The original crate graph, private layouts, full
callee graph, linked image, runtime semantics and complete storage
denominator remain open. Can one shared writer implementation now
reproduce both 0x1546700 and 0x1546000 and their unwind paths?
