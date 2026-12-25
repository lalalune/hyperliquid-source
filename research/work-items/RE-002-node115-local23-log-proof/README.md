# RE-002 #3929 · log level formatting in node #115

Worker local23-log, foundation / vendored-crates. Base
`3ec973d625a1aced38545d4d46000651ed099323`. Static Linux x86-64 input
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

**Coordinator candidate** — upgrade existing `node115-vendor-4735b00`
(0x4735b00..0x4735b23) from 27/35 raw to 35/35 linked. Also resolve
one GOTPCREL field at +941 in the existing 0x47385a0 caller. No new
extent, data credit, registry edits or gate changes. This packet adds
the verifier, two offline logs, this report and their checksum manifest.

## Source and feature boundary

`src/hl-node/Cargo.toml` patches log to `vendor/log-0.4.35` (MIT OR Apache-2.0,
VCS metadata a46450ba763280c29d35b53aa8ad0ff1fc1d78d0). The cached public
.crate with the digest in archives.log contains 25 files. Removing its
Cargo.lock gives exactly the 24 vendored files, including the normalized
manifest. No local code fork found. The node's own Cargo.lock and frozen
inverse feature graph give default-only log via native-tls 0.2.12.
`src/hl-node/src/tls_client.rs:170` builds the native connector. The OpenSSL
backend's root certificate loop uses debug! on add_cert failure at
`src/hl-node/vendor/native-tls-0.2.12/src/imp/openssl.rs:296`. The other
debug! there is Android-only. No matching add_cert diagnostic was found
in #115. This does not establish the target TLS backend or its error policy.

The default build lacks set_boxed_logger. Enabling alloc alone emits it
(lib.rs:1453, std also enables alloc). The registered 233-byte #115 setter
at 0x47359e0 was attributed by RE-002-node115-thinlto-external-slots-link
to a 0.4.28 rebuild. Its FDE and target digest are checked here. Given that
attribution, the independent default-only graph cannot supply that API
from 0.4.35. Neither the exact target version nor std versus alloc follows.
RE-002-node115-vendor-inventory and RE-002-build-provenance supply no exact
log pin. The ELF contains seven z_vendor/log4rs/ occurrences and no
z_vendor/log/ or z_forks/log/ markers. The rustc version string matches
the replay compiler. Target flags and private modifications remain unknown.

## Source to ELF

1. Compile the unmodified lib.rs twice with rustc +1.95.0, edition 2021,
   -O, lib object output, with and without alloc. Use the default object
   for the comparison. Level and LevelFilter Display bodies and relocations
   coincide. The default bytes also equal the archived vendor-census
   candidate across several releases. Both census source and target hashes
   are checked and differences recomputed. The seed catalogue is empty.
2. Independently locate the unique matching 96-byte relro array by comparing
   the object's six R_X86_64_64 string slices against all corresponding
   ELF RELATIVE addends and lengths. This confirms the existing
   RE-002-i11363-data-objects-harnesses-w1 table at 0x64944c0, directly
   before the previously reported NopLogger vtable. Resolve the other
   symbol through RE-002-node115-std-table-link and verify its full 1065
   linked bytes. Each destination has one GOT slot. Compute slot + addend
   minus field VA from the source relocations at +13 and +31. This predicts
   all eight differences without reading target instruction operands for
   placement. The 16-byte stride selects the name and length before a tail
   jump to Formatter::pad. No comparison masks on this linked body.
3. The incoming GOT load at 0x473894a is in the rust-tls-runtime-census
   log4rs FormattedChunk::encode rebuild (rt_deep_thinlto locks log4rs
   1.3.0 and log 0.4.27). The published pattern/mod.rs:605 Level arm
   formats record.level() with Display. Jump table 0x7defa0 entry 1 leads
   to 0x4738936. The fourth argument saved in r12 supplies a word at +0x30.
   Its stack address and the loaded callback form the pair at rsp+0x20,
   passed through the shared indirect write at 0x473898d. This supports
   Level at this use, despite the LevelFilter alias. The callback field
   is independently predicted from the formatter's unique GOT entry and
   the prior caller relocation. The prior census lacks its symbol name.
   The record interpretation is inferred from this source and control flow.
   No concrete writer, private logging configuration or runtime use is proven.
4. Raw caller agreement stays 2295/2543. Of 248 differences, 246 fall in
   relocation fields and two are the checked GOTTPOFF relaxation opcode
   change. Only four differing bytes are resolved here. The other 244
   remain outside this proof, including TLS placement. The log hashes
   sorted caller difference offsets as little-endian u16 values. The
   verifier checks indexed ranges against actual PC-relative FDE headers.
   Corrupting ERROR to point to same-length DEBUG eliminates the array
   match. Flipping one caller displacement bit redirects to data and
   fails the formatter destination check.

## Replay from repository root

Requires the indexed checkout, Python with capstone and pyelftools, and
Linux AMD64 Rust 1.95.0. Only the optional archive check needs the two
cached public .crate files. All target reads are static.

```sh
set -eo pipefail
P=research/work-items/RE-002-node115-local23-log-proof
export CARGO_BUILD_JOBS=2
python3 "$P/verify.py" | cmp - "$P/offline.log"
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 "$P/verify.py" --archives | grep '^archive ' | cmp - "$P/archives.log"
```

make doctor passed. make verify verified imports and pinned repositories
but timed out in tools/verify_packets.py on both attempts (90 s and 600 s
shell limits). No repository-wide pass or independent test failure claimed.
