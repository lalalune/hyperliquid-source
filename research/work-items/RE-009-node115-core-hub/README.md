# RE-009 · Core database hub construction

Target Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3`. This extends the
[ownership study](../RE-009-node115-db-hub-ownership/README.md) from
the open call to the publication of the shared hub. The [Rust probe](probe.rs)
uses its path types, owner registry and parent check with real rocksdb
0.21.0 handles on fresh synthetic data.

## Caller and constructor

The FDE at 0x51cf360 calls 0x57c4420 with the destination at RSP+0x620,
passes that address to 0x4e33ef0 at 0x51d04c0 and clears ESI just
before the call. This invocation takes the default cache arm. The caller
retains the result, adds 16 for the payload and passes it in RDX to
0x57c5cf0 with selector 23. This is distinct from the constructor's
own two-byte shard sequence 00 01. The test also supplies an override
to exercise the other input shape.

The constructor checks build mode and renders its home. The default arm
uses the string at static configuration +24 and the suffix
`/hyperliquid_data/db_hub`. The custom arm formats the supplied path.
0x4e33fdc calls the [parent check](../RE-009-node115-checkpoint-parent/README.md).
The shard sequence goes into the [map collector](../RE-009-node115-core-hub-collection/README.md)
at 0x4e3401d. The two shards open in Exchange, Rpc order. The constructor
clones the home and allocates a 64-byte Arc, comprising two counters and
a 48-byte hub. The input directory map is released at 0x4e3411a.
On unwind, 0x4e3422f releases the partially held handle map, 0x4e34271
destroys the unpublished inner value on allocation failure and 0x4e3428c
releases the input. These are distinct paths. Allocation failure was
inspected statically.

## Full function comparisons

| Start | Role | Size | Raw equal | Relocation fields |
| --- | --- | ---: | ---: | ---: |
| 0x4e33ef0 | Core hub constructor | 949 | 778 | 44 |
| 0x4e509a0 | Path format buffer drop | 21 | 17 | 1 |
| 0x4e184e0 | String write_char | 270 | 267 | 1 |
| 0x4e184c0 | Format error Debug | 25 | 22 | 1 |
| 0x4e507a0 | Anyhow error drop | 8 | 8 | 0 |
| 0x1692c30 | Configuration Once shim | 102 | 90 | 3 |
| 0x1692b80 | Configuration Once closure | 102 | 90 | 3 |

[Records](records.json) and [raw Rust bodies](rebuilt.hex) retain exact
FDE comparisons. The only masks are the recorded four-byte PC32, PLT32
and GOTPCREL fields, including the two +20 addends for the build mode
state word. All 773 unmasked bytes in the constructor agree. The
[verifier](verify_core.py) follows calls, slots, literals, source
locations and all five vtables. Each of the 1,477 positions in the
seven windows is challenged independently, including displacements.
Only the constructor is first-party.

The 24-byte format writer's drop slot resolves to a String-compatible
cleanup emitted under a rocksdb::Error drop symbol in this build.
The write methods and table select the writer role. The identical drop
does not identify an error object on this path. The node's parent
unwrap location is db/src/db_hub.rs line 25 column 38. The fixture
location is probe.rs line 74 column 24.

The [default-weight control](control.json) produces 953 bytes and moves
the allocation error from +580 to +734. Compiling the [shared handle
allocation](handles.rs) with LLVM likely branch weight 1024 reproduces
the cold path order and the 949-byte body. This local compiler setting
and the crate split are experimental. Both builds use ThinLTO, overflow
checks, jemalloc and the same Rust source.

Eleven additional comparisons agree without new credit. Three helpers
differ in this link. The parent check still differs at +105, +108 and
+109. The collector has 369 bytes against 370 and ArcInner cleanup has
246 against 46. Separate prior matches do not make this link complete.
The EVM constructor, native open internals, remaining calls, static data,
linked placement, snapshot compatibility and full identity stay open.

## Evidence

Change types: non-ui

Test results: [Offline validation](validation.txt). Two target directories
produced identical logs for both builds. With Rust 1.95.0 and locked
dependencies cached, run from the repository root

```sh
p=research/work-items/RE-009-node115-core-hub
bash "$p/check.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: The fixture isolates HOME and uses cached static
RocksDB and Snappy. Default, custom and EVM roots keep one owner per
handle, preserve data across close and zero-cache reopen, and hold a
surviving database after hub release. Missing Rpc, an obstructed second
open after Exchange creation and a blocked parent exercise error
release. Only the independent Rust fixture runs.
