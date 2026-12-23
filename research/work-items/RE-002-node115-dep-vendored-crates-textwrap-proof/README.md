# RE-002 #3929 · textwrap fill in the clap caller on #115

Tested against f7af0efa5b74dcab057d07570eaa72276c5af13e, Linux x86-64
artifacts/node/115/hl-node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are ELF VAs. This packet proposes upgrading the existing
node115-i3929-p01clap-165bcd0 window, with no added extent or gate changes.

## What changed

Can the 250 raw differences in Wrapper::fill be predicted without decoding
its own references? [export.py](export.py) saves the compiler sections in
hex, actual [offset, ELF type, addend, symbol] tuples, four table payloads
and ordered Location metadata in [object.json](object.json).
[verify.py](verify.py) computes all 39 GOTPCREL, 22 PC32 and three PLT32
fields as destination plus addend minus field VA before comparing fill.
[Offline output](offline.log) records every field and the linked digest.
3,807/4,057 equal bytes became **4,057/4,057**, zero masked bytes.

* The [inventory](../RE-002-node115-vendor-inventory/inventory.json)
  lists two files with no version. Both suffixes occur once in .rodata,
  including splitting.rs at the [provenance](../RE-002-build-provenance/provenance-115.json)
  offset 0x436ff9. The registered [clap census](../RE-002-i3929-p01-clap-parser-help/census.json)
  checked decoded references. The [other build](../RE-002-node115-clap-helper-references-link/README.md)
  had a 4,302-byte fill and excluded it. That mismatch remains specific to
  that build. The saved 4,057-byte ThinLTO section here matches the census
  source hash and field map.
* Two direct calls at 0x1656380 and 0x1656557 in the registered clap
  iterator specialization reach 0x165bcd0. Its call at 0x165c3f4 uses
  GOT 0x64e1d98, bound by R_X86_64_RELATIVE to 0x5cd2d50. This agrees
  with textwrap 0.11.0 lib.rs:525 splitting final_word. Identify the
  splitter by unique 128-byte prefix among equal-size disjoint FDEs,
  then verify all non-field bytes and registered HyphenSplitter label.
  This build's split has 42 raw differences across 56 excluded bytes
  (14 fields), a different symbol hash from the registered build and
  no independent linked claim here. FDE headers confirm PC ranges and
  LSDA pointers. Linear decoding checks every direct jump destination
  against instruction boundaries, without claiming full unwind equivalence.
* Nine symbols use 311 sites in other hash-checked census bodies, using
  peer symbol labels and independently decoding the displacements.
  Three use registered helper symbols, checked body hashes and unique
  GOT slots. Four complete compiler tables each occur once in .rodata.
  The splitter and these tables also have unique slots. This relies on
  peer attribution and registry labels, without rebuilding every helper.
* Resolve Location pointers from dynamic RELATIVE records. Compare path
  suffixes after mapping versioned registry roots to z_vendor and core
  to library/core, retaining line and column. One contiguous 23-record
  run follows compiler section order, including an intervening clap
  flag record. The enumerate and tables records alone have 23 and two
  placements. All 23 wrong substitutions fail, as does substituting
  str_width for split. Corrupting the final column destroys the run.

The evidence supports the public 0.11.0 implementation at this interface.
The node's original lockfile, private edits elsewhere, exact flags and
whole dependency identity remain unknown. No node execution. Next,
resolve the 14 splitter fields for this build independently.

## Replay from the repository root

Python 3.12, pyelftools 0.32, Capstone 5.0.7 and the existing #115 FDE index.
Only this packet changes. Check the saved inputs offline with

```sh
p=research/work-items/RE-002-node115-dep-vendored-crates-textwrap-proof
mkdir -p work/tw
python3 -B "$p/verify.py" >work/tw/replay.log
cmp "$p/offline.log" work/tw/replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Rebuild the existing licensed probe with rustc 1.95.0 (59807616e),
release opt-level 3, overflow checks and thin LTO. The lock pins clap
2.34.0 without default features, textwrap 0.11.0 (MIT, archive SHA-256
d326610f408c7a4eb6f51c37c330e496b08506c9457c9d34287ecc38809fb060),
unicode-width 0.1.13 and tikv-jemallocator 0.6.0. First populate the
locked cache if needed. Compiler-generated local names may depend on paths.

```sh
cp -r research/work-items/RE-002-i3929-p01-clap-parser-help/harness work/tw/
(cd work/tw/harness && cargo +1.95.0 fetch --locked --target x86_64-unknown-linux-gnu)
RUSTFLAGS="-C save-temps" cargo +1.95.0 build --offline --release --locked -j2 \
  --manifest-path work/tw/harness/Cargo.toml --target-dir work/tw/build
python3 -B "$p/export.py" work/tw/build/release/deps >work/tw/rebuilt.json
cmp "$p/object.json" work/tw/rebuilt.json
```

make doctor passed. make verify authenticated imports then failed in
verify_packets on an unrelated digest for tools/node115_lu_bintableinit_caller_6sites.py.
No shared files changed. Packet checks are isolated from that failure.
