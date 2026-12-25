# RE-007 #3916 rank producer and unwind proof

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base `2c805381113feb492106d1a1f7125d14f4204835`. Packet only.
Coordinator candidate for upgrading the existing RE-002-node115-rust-vendor-wave6-census
row at 0x457d950..0x457da7a, vendored Rayon in risk. No additional FDE
coverage or gate change. The seed catalogue is empty. The FDE index lists
83972 and 83973 for this producer and its disjoint peer. Replay reads the
actual header and FDE records.

## Reproduce from repository root

```sh
p=research/work-items/RE-007-node115-part-risk-57-proof
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/verify.py" >work/replay57.log
cmp "$p/offline.log" work/replay57.log
```

Python with Capstone 5.0.7 and pyelftools 0.32. The verifier invokes

```sh
CARGO_TARGET_DIR=$PWD/work/r57 RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" cargo +1.95.0 build --offline -j2 --release --locked --bin recon --manifest-path src/node115-risk-rank-collect/Cargo.toml
```

Use a fresh work/r57 for the first build. Exact symbol hashes may depend on
build paths. offline.log includes compiler hex and ELF RELA records for all
three code excerpts. make doctor passed. make verify passed target hashing
but failed packet verification on src/node115-agent-erase-state/nonce.rs.
Earlier at f7af0efa5b it stopped on tools/node115_lu_bintableinit_caller_6sites.py.
Neither file is in this change.

## Observations

The actual main.rs scan::ranked closure appears in the v0 producer and
bridge names. The crate uses the position-rank account/map/meta/rank
sources and risk stand-in, IndexMap 2.7.1, Rayon 1.10.0, rayon-core 1.12.1,
tikv-jemallocator 0.6.0 and rows/lib.rs for shared push growth.
The executable's main black-boxes None. The test compares post-ThinLTO
objects statically. No node execution or runtime rank claim.

* Producer raw 254/298. All 44 different bytes fall in 11 four-byte RELA
  fields. The peer at 0x457da80 matches outside those fields except for
  shifts 4 versus 3 on both free paths. Its nine shared references supply
  addresses independently of the tested body. The verifier checks GOT
  RELATIVE addends against registered registry, jemalloc and sysroot
  entries, the unwind PLT symbol, assertion text and vec.rs:197:9.
  The filename prefix and length differ. The target uses z_vendor.
* Two private destinations come from disjoint registered functions.
  The exact Rust relocation symbols bind the bridge to the 554-byte
  RE-007-node115-risk-rank-collect helper (518 raw, calls 0x3913ec0)
  and the cleanup to the 192-byte Drain drop at 0x4534c70
  (160 raw, RE-001-node115-exact-copy-registration). Both match outside
  their own ELF fields. Their internal relocations remain unplaced here.
  The peer selects different helpers. This establishes consistency with
  those placements without claiming uniqueness among identical drop bodies.
* For each producer field the test compares the signed word with S+A-P
  using the selected code, PLT, GOT slot or data address. No writes to
  machine code. All 298 bytes accounted for under placement. Independent
  one-bit flips at +0x97, +0x100, +0xe6 and +0xc1 must fail.
* FDE 0x12b0e34 has the same 95 CFI and padding bytes after augmentation.
  Its LSDA pointer resolves to 0x340e34. All 28 bytes match the compiler
  table. The first protected range includes the bridge call at 0x457d9e6
  and lands at 0x457da47. The cleanup call at 0x457da4f is itself
  protected with landing at 0x457da74 (panic_in_cleanup). Branches and
  protected boundaries are checked against decoded instruction starts.

## Interpretation and limits

The shifts imply eight-byte input items on normal and unwind deallocation,
consistent with owned Vec of user references. The adjacent producer uses
16-byte items. This connects the rank bridge to its owning producer and
distinguishes its cleanup from the peer. Placement is conditional on the
registered helper identities and shared peer layout. CIE personality,
full data identity, linked ELF equivalence, upstream business caller and
the stand-in's behavior remain outside this proof.
