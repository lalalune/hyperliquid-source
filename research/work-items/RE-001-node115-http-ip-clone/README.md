# RE-001 #3929 · IpAddr cloning in HTTP extensions

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Foundation, dependency vendored-crates. S3 empty row 23885, reference f9812cae34.
Only static ELF reads and compiler output. No executable run.

## Observations

ELF VA 0x25ebd70–0x25ebdaa is one complete .text FDE. The function allocates
17 bytes and copies byte 16 and the first 16 bytes. It returns a pointer and
the table at 0x6433038. On null it passes alignment 1 and size 17 to the
allocation error handler. Both incoming RELATIVE entries point to this one FDE.

| AnyClone | Any | type_id | clone_box | as_any | as_any_mut | into_any |
| --- | --- | --- | --- | --- | --- | --- |
| 0x6433038 | 0x6433018 | 0x25e7530 | 0x25ebd70 | 0x25ebd50 | 0x25ebd40 | 0x25ebd60 |
| 0x6443ed8 | 0x6443d08 | 0x29aee00 | 0x25ebd70 | 0x29b07c0 | 0x29b07b0 | 0x29b07d0 |

Both tables have a null drop, size 17 and alignment 1. Each conversion returns
the corresponding Any table whose fourth slot points back to the same type_id.
Both type_id methods reference the same 16 bytes at 0x456060 that the compiler
emits for std::net::IpAddr. [Records](census.json) include all eight sibling
checks and destinations. The clone returns the first table even when reached
through the second. No credit for table data, sibling bodies or a second clone.

## Inference and comparison

Inserting IpAddr in http 1.3.1 Extensions emits the five methods in this order.
The equivalent 1.4.2 and 1.6.0 probes also produced a 58-byte clone but had
a sixth type_name slot. The target's next words point to unrelated drop glue
at 0x25f9bd0 and 0x29ed100. The table supports the older layout. It does not
identify a unique crate revision or explain how the duplicate tables arose.

[Two builds](offline.log) produced identical clone bytes and references.
46/58 raw and 46/46 outside three four-byte relocations with addend -4.
GOTPCREL +11 resolves via 0x64df480 to 0x6355830 (_rjem_malloc), PC32 +36 to
0x6433038 and GOTPCREL +54 via 0x64df490 to 0x141e251 (handle_alloc_error).
One bit changed at each stable byte fails. Mutating any displacement byte
passes masking but changes its destination. Increasing the frame range by
one fails. CIE agrees, compiler CFA has four extra trailing DW_CFA_nop bytes,
no LSDA. No linked address prediction, allocator rebuild or gate change.
Next trace which insertion sites supply each of the two tables.

## Reproduce

Run from the root on Linux x86-64 with Python 3.12 and rustc 1.95.0.
Use the locked http dependency of order_book_server at submodule
8b4f237904f683aca2dba21a07d87e831ead2a97. Only the dependency is built.
The Chrono harness supplies tikv-jemallocator 0.6.0.

    p=research/work-items/RE-001-node115-http-ip-clone
    m=research/work-items/RE-002-i3929-chrono-delayedformat-census/harness/Cargo.toml
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    w=$(mktemp -d work/ip-clone.XXXXXXXX)
    cargo +1.95.0 fetch --target x86_64-unknown-linux-gnu --locked --manifest-path upstream/order_book_server/Cargo.toml
    for i in c d; do
      CARGO_TARGET_DIR="$PWD/$w/j$i" RUSTFLAGS="-C save-temps" cargo +1.95.0 build -j3 --offline --locked --release -p chrono -p tikv-jemallocator --manifest-path "$m"
      bash "$p/build.sh" "$w/$i" "$w/j$i"
    done
    python3 -B "$p/census.py" "$w/c" "$w/d" >"$w/replay"
    diff -u "$p/offline.log" "$w/replay"
    python3 -B "$p/register.py"
    python3 -B tools/byte_window_overlaps.py
    make verify catalogue-check

Initial capture adds --write to census.py and --register to register.py, then runs make catalogue.
