# RE-002. Unplaced writer methods and destructor variants

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Ten complete dispatch FDEs have 558/624 equal raw bytes. All 544
bytes outside 20 compiler relocation fields agree. Every measured
function still differs from the target. The [compiler sections](bodies.bin)
retain their original fields with no substitutions.

| Receiver | Methods | Native FDE starts | Raw bytes |
| --- | --- | --- | ---: |
| RightAlignWriter, 56 bytes | write_vectored, write_all, drop_in_place | 0x4736a00, 0x4737990, 0x4738250 | 265/291 |
| RightAlignWriter, 64 bytes | write_vectored, write_all, drop_in_place | 0x4736b40, 0x4737b70, 0x47381d0 | 265/291 |
| Console WriterLock | write, write_fmt, set_style | 0x4747670, 0x4747710, 0x4747850 | 27/37 |
| Rolling LogWriter | flush | 0x474d180 | 1/5 |

## Evidence

The [replay](rebuild.py) first reproduces the [raw dispatch tables](../RE-002-node115-hashbrown-io-dispatch-raw/).
The receiver layout, slot identity and larger neighbors are important
for short branch stubs. In particular, only the jump opcode at
0x474d180 compares outside its compiler field. The independent table
at 0x6495360 identifies this as a flush slot.

Both [Wave 20 A](../RE-001-node115-wave20-unattributed-a-census/)
harnesses use log4rs 1.3.0. The thinlto_sv1 probe provides the eight
writer methods. Its RightAlignWriter destructors have 129 bytes versus
124 on the node. The [records](records.json) preserve these two
negative comparisons and compiler section hashes. The
w6_log4rs_chrono_hyper16 compiler tables for the same 56-byte and
64-byte layouts agree in all five writer slots at offsets 24 through
56. Their drop entries select 124-byte compiler sections. Both emit
identical bytes with two unresolved GOTPCREL fields. Dispatch layout
distinguishes their receiver types.

Both write_vectored branches and the write_all direct call go to the
same receiver's write slot in each RightAlignWriter table. Each drop
loads the helper through a GOT slot into r13 and later jumps through
that same slot. The replay records native PC-relative references
separately from the compiler fields. It rejects each missing field,
each unmasked candidate, shorter and longer extents, and every byte
mutation outside a compiler field. Mutations within the 80 field
bytes pass the masked check. PC32, PLT32 and GOTPCREL fields each
occupy four bytes. Exact upstream versions and all helper placements
remain open. Nearby RollingFileAppender drop and WriterLock
write_all_vectored still differ in length in the companion packet.

## Offline replay

Use Python 3.14 with pyelftools 0.33 and Rust 1.95.0 on Linux x86-64.
Repeat in a fresh directory. The [offline log](offline.log) contains
both comparisons. Only the compiler and static ELF readers run.

```sh
set -eu
p=research/work-items/RE-002-node115-hashbrown-io-dispatch-qualified
(cd "$p" && sha256sum -c MANIFEST.sha256)
h=research/work-items/RE-001-node115-wave20-unattributed-a-census/harness
mkdir -p work
build=$(mktemp -d "$PWD/work/io-dispatch-qualified.XXXXXXXX")
CARGO_TARGET_DIR="$build/sv1" RUSTFLAGS="-C save-temps" cargo +1.95.0 build \
    --manifest-path "$h/thinlto_sv1/Cargo.toml" --release --locked --offline \
    --target x86_64-unknown-linux-gnu
CARGO_TARGET_DIR="$build/w6" RUSTFLAGS="-C save-temps" cargo +1.95.0 build \
    --manifest-path "$h/w6_log4rs_chrono_hyper16/Cargo.toml" --release --locked --offline
python3 -B "$p/rebuild.py" "$build/sv1" "$build/w6"
```
