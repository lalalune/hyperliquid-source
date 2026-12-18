# RE-002. Anyhow message cleanup on Linux x86-64 #115

Target SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

[Compiler output](bodies.bin) matches 453 of 575 bytes directly and all
451 bytes outside 31 unplaced fields. No whole function matches literally.
There are three new windows and one replacement.

| Start | Method | Receiver | Bytes | Direct | Fields |
| --- | --- | --- | ---: | ---: | ---: |
| 0x29e1900 | drop_in_place | String | 159 | 127 | 8 |
| 0x2a01a40 | object_drop | String | 183 | 143 | 10 |
| 0x2a01ee0 | object_drop_front | String | 141 | 109 | 8 |
| 0x4746960 | drop_in_place | &str | 92 | 74 | 5 |

The [probe](probe.rs) uses public Anyhow 1.0.86 and tikv-jemallocator
0.6.0 from the Wave 20 A thinlto_sv1 harness. The compiler emits the
actual `ErrorImpl<MessageError<T>>` drop and helper tables. The selected
profile retains both message constructors at opt-level 3 with four codegen
units. [All 80 builds](profiles.tsv) retain object-list hashes and method
lengths across five constructor combinations, two optimization levels and
eight codegen-unit settings. Replay compiles them before opening node #115.

## Receiver and call checks

[Replay](rebuild.py) follows object_ref and object_boxed in each Anyhow
table. The compiler and target agree on Error and Display slots, receiver
sizes, alignment, all six helper bodies outside fields and the downcast
TypeId of the *inner* String or &str. Both wrapper TypeIds differ for each
receiver. The exact upstream version and build remain unknown.

| Message | Anyhow table | Inner Error | Boxed Error |
| --- | --- | --- | --- |
| String | 0x6444bb8 | 0x6444548 | 0x6444980 |
| &str | 0x6494fd8 | 0x6494e18 | 0x6494f80 |

The [prior HSE2 record](../RE-002-i3929-harness-same-extent-wave2/census.json)
at index 343 is preserved. Its 141-byte object_drop candidate matches the
borrowed form in this probe and disagrees at offsets 65 and 118. Slot 32
of the 80-byte String receiver instead selects object_drop_front. The
compiler emits size 80 on both release paths, replacing 72. The earlier
107/141 comparison and the unmodified replacement appear in the
[records](records.json). Other helpers keep existing ownership.

All references in these four functions are checked as observations,
without changing compiler fields. They include calls to the full
246-byte vector helper, the jemalloc and panic GOT entries, the
`_Unwind_Resume` import, the invalid Once state diagnostic and the
futex source location. Single-byte damage at each of 575 offsets must
change the source digest. Only bytes in recorded fields can pass a
relocation-qualified comparison. Eight extension or truncation controls
check extent. No whole ELF, integrated release or identity gate follows.

## Offline replay

Run on Linux x86-64 with Rust 1.95.0 and pyelftools 0.33. Use a fresh
build directory for each replay. The [offline log](offline.log) records
the two retained compiler roots. The probe and captured node stay unexecuted.

```sh
set -eu
p=research/work-items/RE-002-node115-hashbrown-anyhow-message-drops
(cd "$p" && sha256sum -c MANIFEST.sha256)
h=research/work-items/RE-001-node115-wave20-unattributed-a-census/harness
mkdir -p work
build=$(mktemp -d "$PWD/work/message-drops.XXXXXXXX")
CARGO_TARGET_DIR="$build" RUSTFLAGS="-C save-temps" cargo +1.95.0 build \
    --manifest-path "$h/thinlto_sv1/Cargo.toml" --release --locked --offline \
    --target x86_64-unknown-linux-gnu
python3 -B "$p/rebuild.py" "$build"
```
