# RE-007 #3920 · Reloading a live DEX metadata record

Component `dex-registry`. Linux x86-64 `hl-node` #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree `235301406f18926c24928a38a6b54c74c360257e`. The adapter and
tests are independently authored Rust under MIT. [offline.log](offline.log)
pins their SHA-256 hashes, the crate manifest and lock, the reader, writers,
local dependencies and both oracle tables.

## Question and result

Can the in-memory row produced by the #115 MessagePack reader or the
HIP-3 creation constructor be used by the live registry, disabled, written
and reloaded with all its decoded fields intact? On the reference tree
`metadata_reader::MetadataRead` and `schema::DexMetadata` were separate types.
The latter stored three opaque optional payloads. Its example backstop and fee
payloads were only assembled by a test.

[reload.rs](../../../src/dex-registry/src/reload.rs) adds
`DexMetadata::try_from(MetadataRead)` and `reload::decode_exact(&[u8])`.
The latter accepts one complete record and reports the prefix reader's
error and consumed count. A suffix after success is a separate framing
error imposed by this adapter. The native reader stops at the first record.
Callers can use the prefix reader and the conversion separately.

The result preserves the **decoded state** through
`DexMetadata::encode_msgpack(WireMode::Map, ...)`. Named mode keeps positions
unambiguous when fields are omitted. The prior reader packet shows why
sparse compact arrays can shift fields, including a silent change to
approval flags. No change to compact writing is claimed.

## Reproduce

From the repository root, Python 3.12 with Capstone 5.0.7 for static
inspection, and Rust 1.95.0 on Linux x86-64 for the offline tests. Static
inspection was run on Darwin arm64. No captured executable or target bytes
were run. The two existing oracle tables were read as data.

```sh
set -eu
p=research/work-items/RE-007-i3920-metadata-reload
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"
export CARGO_TARGET_DIR="$PWD/work/i3920-reload-target"
export CARGO_INCREMENTAL=0 CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 RUST_TEST_THREADS=1
m=src/dex-registry/Cargo.toml
cargo +1.95.0 test --offline --locked -j1 --manifest-path "$m" --lib --test dex_metadata_reader_emulated --test hip3_schema_reader_emulated --test reload
cargo +1.95.0 test --offline --locked -j1 --manifest-path "$m" --test reload --release
rustfmt +1.95.0 --edition 2021 --check src/dex-registry/src/reload.rs src/dex-registry/tests/reload.rs
cargo +1.95.0 clippy --offline --locked -j1 --manifest-path "$m" --test reload --no-deps
RUSTDOCFLAGS='-D rustdoc::broken_intra_doc_links' cargo +1.95.0 doc --offline --locked -j1 --manifest-path "$m" --no-deps
python3 -B "$p/controls.py" > work/i3920-reload-controls.tsv
diff -u "$p/controls.tsv" work/i3920-reload-controls.tsv
```

[verify.py](verify.py) verifies both target and metadata oracle digests.
It reads the ELF sections and actual `.eh_frame` records, disassembles each
selected range from its start to its exclusive end and checks the selected
instruction boundaries. `--emit` prints the full [anchors.tsv](anchors.tsv)
for comparison. The table holds **30 FDE digests, 190 selected instructions
with raw bytes, one jump table, ten literals and four RELATIVE relocations**.
All coordinates are linked ELF virtual addresses. No bytes are masked.

## Evidence

The [reader oracle](../RE-007-i3920-dex-metadata-reader/README.md) covers
`0x17b9270` and its calls at `0x17b937b` and `0x17b93bf` to the HIP-3 and
Main visitors. The [schema oracle](../RE-007-i3920-hip3-schema-reader/README.md)
covers `0x1af49d0`, called at `0x1c31993`. The
[creation packet](../RE-007-i3920-dex-creation-success/README.md) identifies
the creation flag tested at `0x446a550` before `cmove` at `0x446a555`. Its
low bit distinguishes a present empty star record from an absent one.

The following observations connect those records to the **owned**
[envelope writer](../dex-registry-main-hip3-state-codec-115/README.md)
at `0x2bc2700`. Names for the data structures are inferred from field labels,
layout and the existing reader data. Offsets are relative to the HIP-3 value.

| Field | Observed path and decision |
| --- | --- |
| Required records | `+0xf8` limits, pointer at `+0x128` schema and `+0xd0` state go to `0x2bc1190`, `0x2bc17c0`, `0x2bc0900`. The latter reads the disabled byte at state +32 and a separate boolean at +33. Jump table `0x60923c` selects Na, UserDisabled, ValidatorDisabled, m. The boolean uses `0x226a340`. |
| Backstop | The count at `+0x30` gates `0x2bc2b11 → 0x21f4640 → 0x2750eb0`. Overlapping stores at `0x2750f20` and `0x2750f2f` spell `user_to_deposit`. The sequence at `0x224d600` advances by 40 bytes. `0x228a720` writes a two-element tuple through `0x22962a0` (20-byte address through `0x64e4d08 → 0x2eabb50`, 42-byte buffer) and `0x2296fa0` (unsigned qword). |
| Star state | The word at `+0x90` is compared with `0x8000000000000001`. `0x2bc2b55 → 0x21f5d30 → 0x2bc37a0` emits the present value even when both maps are empty. The `as` and `mes` paths call `0x22671c0` and `0x2268260`. In `0x2291710`, tag 2 yields nil, otherwise `0x2bc5690` tests the two flags independently for keys `r` and `b`. |
| Fee state | The count at `+0x78` gates the sequence at `+0x48`. `0x2bc2b86 → 0x21f5ec0 → 0x224b130` walks 48-byte entries with the key at +40. `0x228e480` writes pairs and calls `0x2bc4cf0` for the value. It writes nested `df`, `fs` (marker cb, qword byte swap at `0x2bc4e02`), `gm` (0 enabled, 1 disabled, 2 blocked through `0x29249e0`) and `lct` (zero date word goes to nil writer `0x226a3b0`). |
| Timestamps | Both state timestamps and present `lct` pass the four-byte name `Time` to `0x226cf70`, selecting `0x227e5c0`. Date display through `0x64e1158 → 0x1628bc0`, ASCII T through vtable slot `0x642c218 → 0x21f3630`, and time display through `0x64e1160 → 0x162a760` feed string writer `0x25e8bf0`. |

The Rust conversion retains both pair sequences in input order. It uses the
[existing date and time renderer](../RE-012-date-time-display-115/README.md)
without converting through epoch seconds, and the existing star and
[state encoders](../RE-007-node115-hip3-record-source/README.md).
For publicly constructed reader values the adapter rejects invalid dates
or times, unknown disabled tags, zero Main bucket duration, repeated
backstop or fee keys and lengths above the MessagePack 32-bit limit.
These are representability checks. A successful prefix read already
establishes those invariants.

## Implementation and comparison

[The integration test](../../../src/dex-registry/tests/reload.rs) replays
all 2,207 reader inputs. Its companion `dex_metadata_reader_emulated` compares
the original parsed record or diagnostic and cursor against the oracle.
Reload checks the decoded record again after writing and reading, comparing
each fee scale by its bits. A second named encoding must be byte-stable.

| Check | Result |
| --- | ---: |
| Main and HIP-3 prefixes round-tripped | 27/27 and 219/219 |
| Native reader errors preserved with cursor, including 33 UTF-8 errors | 1,961/1,961 |
| Accepted prefix with a suffix rejected by exact framing | 1/1 |
| Complete records accepted directly | 245/245 |
| Named writer fixtures reproduced byte for byte | 26/26 |
| Debug tests including the 1,792-row schema replay | 35/35 |
| Optimized reload tests | 6/6 |
| Deliberately changed adapters detected | 11/11 |

The input with a suffix is included in the 219 HIP-3 prefixes. The 26 named
inputs are encoder fixtures read by the #115 oracle, not direct output from
executing the #115 writer. Extra controls cover `i64::MIN`, `u64::MAX`, a
negative NaN with payload, negative zero, the accepted year endpoints,
a leap second with nine fraction digits and the 32-bit length boundary.
A live Main and two HIP-3 slots exercise conversion after construction,
a rejected caller, an accepted user disable and a reload. Missing and
duplicate schema fields stop at bytes 29 and 258. Staging the decode before
assignment keeps all three records and clearinghouse markers unchanged.

[controls.py](controls.py) copies the four crates and oracle into a temporary
directory under `work/` and changes only this adapter, one edit per build.
[controls.tsv](controls.tsv) lists the failing test names. Both clean runs
passed. Build failures cannot count as detected mutants. Formatting and
documentation link checks passed. Clippy reported existing warnings in
`scan.rs:19` and `transfer.rs:28`.

## Limits and next question

Ignored keys, spelling aliases, integer widths, input order of maps already
sorted by the reader and defaults already applied cannot be recovered from
`MetadataRead`. Compact records are interpreted exactly as read, including
ambiguous omissions. This packet does not choose a native persistence mode,
establish the outer snapshot layout or claim a transaction protocol.
The original reader's depth-limit caveat still applies. Arbitrary preexisting
opaque bytes on manually built live rows are outside this conversion.

The two Rust profiles exercise behavior. No new instruction identity,
normalization, cleanup closure, caller closure, complete ELF comparison or
component gate is claimed. The next question is which outer snapshot caller
sets the named-layout flag and how it frames adjacent DEX rows.
