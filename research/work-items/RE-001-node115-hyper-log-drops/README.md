# RE-001 #3929 · Hyper cleanup and log4rs error formatting

Foundation allocation, rust-core dependency. Linux x86-64 node #115
artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 7d6b824a75. Four empty S3 rows. ELF virtual addresses.

## Evidence

| Row | FDE, end exclusive | Inferred instantiation | Raw | Outside RELA |
| --- | --- | --- | --- | --- |
| 2927 | 0x1584bf0..0x1584db0 | Debug for log4rs configuration error reference | 396/448 | 396/396 |
| 3718 | 0x15db5a0..0x15db69f | Result of Hyper Response or ClientError | 223/255 | 215/215 |
| 6266 | 0x16cd3a0..0x16cd424 | IntoFuture wrapping both send_request_retryable branches | 126/132 | 120/120 |
| 6756 | 0x16f2900..0x16f2a44 | Hyper connection Builder handshake over MaybeHttpsStream | 272/324 | 264/264 |

The [records](census.json) retain raw code, each symbol, the exact
four-byte PC32, PLT32 or GOTPCREL fields, decoded destinations and
frame data. The formatter occupies slot +24 of the size-8, align-8
table at 0x63fe6f8. All five relative entries in the switch at
0x467d18 land at the compiled offsets. The variant strings include
DuplicateAppenderName and InvalidLoggerName. All five strings, the
punctuation and the PadAdapter table at 0x64078f8 match the object
data before relocations. Three Write slots resolve to FDE starts.
The reference trait implementation is in core. The error type is
inferred from the strings and the harness exercising log4rs 1.3.0.

The three other bodies are core drop glue. Calls at 0x15cf043 and
0x15cf05b enter the ClientError result cleanup. The two futures-util
polls at 0x16d7460 and 0x16d7870 call the same IntoFuture cleanup at
0x16d7537 and 0x16d78f8. It dispatches to the receiver at 0x16cdd30
or the result at 0x16cd580, consistent with the [receiver analysis](../RE-002-node115-tokio-oneshot-receivers-link/).
The handshake calls at 0x16f9ac5 and 0x16faa5b enter a destructor with
SSL_free and BIO_meth_free imported at 0x64dfe68 and 0x64dfe70.
Direct destinations are checked against FDE starts or the unwind PLT.
Repeated GOT operands agree on the destination for each helper.

## Reproduce

Use Linux x86-64, Python 3.12.3, rustc 1.95.0, and the licensed
dependencies of the [Wave 6 harness](../RE-002-node115-rust-vendor-wave6-census/w6_log4rs_chrono_hyper16/).
Hyper is 0.14.16 and Tokio is 1.45.1 in this probe. Build only.
Run from the root with the lockfile dependencies cached.

    p=research/work-items/RE-001-node115-hyper-log-drops
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    w=$(mktemp -d work/hyper-log.XXXXXXXX)
    for d in "$w/a" "$w/b"; do bash "$p/build.sh" "$d"; done
    python3 -B "$p/census.py" "$w/a" "$w/b" > "$w/log"
    diff -u "$p/offline.log" "$w/log"
    python3 -B "$p/register.py"
    python3 -B tools/byte_window_overlaps.py
    make verify catalogue-check

Initial capture adds --write to census.py and --register to register.py
before make catalogue. [Both builds](offline.log) agree. The 32-unit
probe produced the first two rows. Setting the final crate LLVM inline
threshold to 150 produced the last two. The default release build
emitted a 416-byte IntoFuture destructor instead of 132. These flags
and crate versions describe the probes. They do not uniquely recover
the target build. No transplant or target execution.

All 1,159 byte positions were individually mutated. Each flip either
breaks comparison or redirects a checked operand. Shortening any frame
by one fails. All four unwind comparisons pass, including the two
exception tables. No credit for additional functions, data, absolute
unwind placement, full helper closure or gates. The [Wave 3 receiver](../RE-002-i3929-harness-same-extent-wave3/)
at 0x16cdd30 already has a 232-byte comparison in the inline registry.
Its source at bodies.bin offset 6685 has SHA-256
20810170ddec2feb09661e0e5611dc9df3ba18fe85fcf7313960010d74729623.
Neither IntoFuture tail call adds receiver credit. Next compare the
nested H2 handshake cleanup at 0x16f22f0 called by 0x16f2900.

0x15db5a0 and 0x16cd3a0 have since been registered as node115-hhinst-15db5a0
and node115-hhinst-16cd3a0. They stay here as compared controls without credit.
This packet registers the other two FDEs, 772 bytes.
