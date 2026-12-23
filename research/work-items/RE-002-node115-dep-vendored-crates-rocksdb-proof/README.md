# RE-002 #3929 · #115 Rust RocksDB iterator and unwind linkage

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Storage and build provenance. Tested checkout and reference packets at
`0010df541247368a9c7a766b44da5b31c066b551`. Addresses are ELF virtual
addresses before load bias. Can all eleven fields in the published-crate
iterator comparison be placed consistently with the native calls, source
Location and exception table?

## Observations

[Wave 5](../RE-002-node115-rust-vendor-wave5-census/census.json) records
a unique FDE candidate for DBCommon::iterator. [RE-001](../RE-001-node115-db-iterator-mode-dispatch/README.md)
already describes its mode dispatch. This replay adds a complete placement
comparison and decodes the two exception edges into that CFG.

| Window, exclusive end | Raw equal | Fields | Placed equal |
| --- | ---: | ---: | ---: |
| iterator 0x2a0da50..0x2a0db3e | 194/238 | 11 | 238/238 |
| ReadOptions drop 0x2437f20..0x2437f7d | 81/93 | 3 | 93/93 |

The second result reproduces [RE-009](../RE-009-node115-native-block-reads/README.md)
as a callee check. The coordinator candidate is an upgrade to the existing
iterator interval, zero additional covered bytes. Neither row changes a gate.

[Offline output](offline.txt) lists every field offset, kind, placement,
resolved GOT destination and linked body hash. The input bytes come from
Wave 5 bodies.bin at 186780 and RE-009 rebuilt.hex at decoded offset 2031.
Each starts with the recorded source body digest. Each four-byte field
is initially zero. Apply S + A − P with A = −4 using reviewed slot VAs
for GOTPCREL, data VA for PC32 and local function or PLT VA for PLT32.
No masks or target instruction bytes enter the rebuilt bodies. Placements
are target-derived hypotheses. Wave 5 omits relocation symbol names, so
the name assignments are inferred. The verifier checks relative relocations
against named function hashes from the RocksDB Snappy source-link and
text-tail, jemalloc source-link and sysroot call-link reports. It follows
the PLT jump to the _Unwind_Resume JUMP_SLOT. Runtime resolution is open.

FDE 0x116989c points through its zPLR augmentation to LSDA 0x24ee7c.
The call-site bytes begin `ff9b150111 c4010dd30100 d6010ae80101 e0010e0000`.
The null test jumps to +196, which loads db_iterator.rs 109:51 from
0x64301c0 and calls unwrap_failed at +203. The protected range [196,209)
has cleanup pad +211. It saves the exception, passes rsp+8 to ReadOptions
drop at +219 and resumes at +227. Range [214,224) covers the drop call
and lands at +232, the panic_in_cleanup call. The final range has no pad.
This ties the failure path to native readoptions_destroy and the two
conditional sdallocx sites in the destructor. No runtime exception was
induced. The verifier checks FDE ranges, full decodes, local direct branch
boundaries and landing sites. It does not interpret every CFI instruction.
Controls mutate the first pad offset in the actual LSDA and redirect the
seek-to-last RELA addend to seek-to-first in memory, bypassing the digest
guard. Both fail their local checks.

## Source discrimination and limits

The [inventory](../RE-002-node115-vendor-inventory/inventory.json) and
[provenance](../RE-002-build-provenance/provenance-115.json) agree on three
unversioned paths beginning with the vendor marker at file offset 0x430b2a.
Eight relocated Location records give six distinct sites. [Archive replay](archives.txt)
checks unwrap() at db.rs 629:60, db_iterator.rs 109:51 and db_options.rs
56:86, then assert!( at db_options.rs 650:9, 3065:13 and 3195:9 in that order.
Of four Apache-2.0 rocksdb releases tested, 0.21.0 fits all six and 0.22.0
fits the first two. Neither later comparison release fits any. The Wave 5
w5_nested_collections_2 harness explicitly selects 0.21.0 with multi-threaded-cf
and locks librocksdb-sys 0.11.0+8.1.1. These pins describe that rebuild.
The ELF stamps agree with rustc 1.95.0 and LLD 22.1.2. Original features,
private edits, local forks, build flags and full source identity remain open.

The independently authored MIT iterator.rs probe models only the observed
owner offset, option storage, valid modes and return shape. It emits the
six FFI references in the same order but yields 248 bytes and ten fields,
missing panic_in_cleanup. It supplies no matching bytes. It is compile-only
and assumes valid native handles. The next check is to recover the original
relocation names by rebuilding the locked Wave 5 CGU and compare its LSDA
and Location payload before attributing private build behavior.

## Replay from repository root

```sh
p=research/work-items/RE-002-node115-dep-vendored-crates-rocksdb-proof
make doctor
make verify
python3 "$p/verify.py" >work/rocksdb-replay.txt
diff -u "$p/offline.txt" work/rocksdb-replay.txt
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The default replay is offline. Version lines reflect the tested Boat host.
The probe command is `rustc +1.95.0 --crate-type lib -A dead_code -O --emit=obj "$p/iterator.rs" -o work/rdb/i.o`
with a temporary output path during replay. The separate source comparison
reads pinned public inputs only. To reproduce with those inputs cached,
run the last two commands below. The first two lines stage the archives.

```sh
mkdir -p work/rdb
for i in 21 22 23 24; do curl -fsSL "https://static.crates.io/crates/rocksdb/rocksdb-0.$i.0.crate" -o "work/rdb/$i.crate"; done
python3 "$p/verify.py" work/rdb >work/rdb/archives.txt
diff -u "$p/archives.txt" work/rdb/archives.txt
```
