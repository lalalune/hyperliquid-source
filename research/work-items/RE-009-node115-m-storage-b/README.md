# RE-009 #3910 • RocksDB panic objects in Linux x86-64 node #115

Can the vendored wrapper's six panic expressions account for eight physical
Location objects, their relocated source names and the three assertion slices?

Target `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reviewed main through bbe2705c14dd7463f0bea77a803a9b3f659015a0.
The storage work is valid and incomplete. RE-009-node115-owned-db-result
links [lalalune #3910](https://github.com/lalalune/hyperliquid-source/issues/3910).
Offline evidence establishes the repository association only. Issue authorship
and live status were unavailable. Storage is 3/4 in the catalogue.
RE-009-i3910-storage-locations covers first-party db/src, and
RE-009-i3910-rocksdb-error-vtables covers different tables. The crate census
already matches the write FDE. This adds the data it references and related
wrapper objects. All candidates are vendored dependency evidence.

## Evidence

From repository root on Linux x86-64 with Python 3.12.3, pyelftools 0.32,
Capstone 5.0.7 and rustc 1.95.0 (59807616e), run

```sh
p=research/work-items/RE-009-node115-m-storage-b
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/replay.py"
python3 "$p/replay.py" --unregistered
```

The last check additionally requires no overlap in the current data registry.
Omit it after integration. Generation used `python3 "$p/replay.py" --generate`.
The script builds inside work/ with the following command (T is the absolute
temporary directory).

```sh
rustc +1.95.0 --edition=2018 --crate-type=cdylib -O -Ccodegen-units=1 --emit=obj,link --remap-path-prefix "$T=/home/ubuntu/hl/code_Mainnet/z_vendor/rocksdb/src" "$T/probe.rs" --out-dir "$T"
```

The MIT harness extracts the operations from Apache-2.0
`src/node115-db/vendor/rocksdb-0.21.0/src` at db.rs 629, db_iterator.rs
109 and db_options.rs 56, 650, 3065 and 3195. It preserves line placement,
supplies reduced types and a declaration for the cache FFI, and returns the
collected vector. Neither ELF runs. An initial edition 2021 trial failed
the block message length check (89 versus 44 in ESI). The crate declares
2018, which gives the observed pointer and length convention.

## Observations and inference

offline.log shows one decoded RIP-relative reference per target record
within indexed FDE bounds and corresponding linked probe references.
The six complete 24-byte input sections each have one R_X86_64_64 at zero.
Both linked images have R_X86_64_RELATIVE there. All eight target file
words are zero and the target addends resolve to the same complete names
as the probe, including the trailing NUL. The three iterator copies use
one probe record. The four contiguous options records span
[0x64c0f00,0x64c0f60). Three sites also load an assertion address in RDI
and length in ESI alongside the Location in RDX. The write slice ends
exactly where the block slice starts at 0x944435.

All 491 file bytes agree without masking (192 records, 185 filenames,
114 assertions). probe.bin concatenates linked probe slices in candidate
order. records.json carries target addends. The replay rejects both
one-byte shifts per object, adjacent record substitutions at plus and
minus 24, shifted and exchanged filename pointers and flipped line bits.
The comparison supports wrapper attribution. The path remap comes from
the target and absolute placements are observed, not independently predicted.
FDE bounds scope disassembly only. No vtable, function, runtime behavior,
first-party or full module equivalence claim follows.

On initial main bf0aa9064 make verify failed at the existing tools/elf_index.py
digest. After automatic sync to e19bacc9b both make doctor and make verify
passed before packet staging. No shared files or gates changed.
