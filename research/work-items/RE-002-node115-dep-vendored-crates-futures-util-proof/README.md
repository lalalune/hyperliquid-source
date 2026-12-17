# RE-002 #3929 · futures-util source discrimination and Ready dispatch on #115

Foundation / vendored-crates, Linux x86-64. Static evidence on base
`1b157f6da57ee103d6ebe0dab58b7fa07f735f00` for hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Only this packet changes. No gate or additional registered bytes requested.

## Source evidence

The ELF confirms the vendor inventory's eight files and build provenance's
first directory offset 0x4327bd and count 8. Neither records a version.
The verifier follows 33 R_X86_64_RELATIVE path pointers to Rust location
records with 12 distinct file/line/column triples. Addresses below are ELF VAs.

Inside FDE [0x1531260,0x15315d0), the blocks at 0x15314cf and 0x15314e8
pass the Select double-poll and unreachable messages respectively, with
lengths 24 and 40, location pointers in RDX and GOT calls resolving to
0x1680bd0 and 0x1680e60. The two select.rs coordinates agree with published
0.3.30 and 0.3.31. Unmodified 0.3.32 puts both tokens one line earlier.
That contradicts a straight 0.3.32 source mapping under ordinary Rust
location reporting. It cannot exclude a patched copy or mixed sources.
Across these eight files the only .30 to .31 edit changes Map::Complete
to Self::Complete at project_replace. The locations do not distinguish them.
All three ready.rs files are identical. No private futures-util fork,
feature set, Cargo graph or exact upstream pin can be established here.

## Native boundary

The following reachable constructor paths return a data pointer and table in
RAX/RDX. Table fields are drop target, size, alignment and poll target.
The log includes the raw return paths, all four drop addresses and body hashes.

| Constructor FDE start | Table LEA | Table | Size / align | Poll FDE start |
|---|---|---|---|---|
| 0x15c8150 | 0x15c85d4 | 0x6400878 | 160 / 8 | 0x15cd4b0 |
| 0x173b210 | 0x173b694 | 0x640dfd8 | 160 / 8 | 0x173bdd0 |
| 0x2b115e0 | 0x2b11a64 | 0x6449038 | 160 / 8 | 0x2b6f100 |
| 0x2e93300 | 0x2e9349b | 0x645d458 | 8 / 8 | 0x2e9a5e0 |

All four paths stage tag 3 and a pointer, allocate and copy 160 bytes.
The first three store 0x501 at pointer+16 and return the copied object's
address. The fourth stores 0x401 there and allocates an additional eight
bytes containing the copied object's address. Its poll loads through RSI
once more. This independently connects the catalogue's hyper
ResponseFuture::error_version candidate (node115-i3929-hfk-2e93300)
to the Pin poll wrapper. The other three callers lack matching start records
in the reviewed byte catalogue. Their types and the meaning of those words
remain open. The paths support a boxed ready result interpretation without
proving a particular fork or that any given dynamic call ran.

The direct poll reads the old first word, writes 4 and branches on old
value 4 to expect_failed. Otherwise it copies 152 bytes after the tag and
returns the old tag with that payload. The probe uses an independent
four-variant layout witness and the actual upstream Future implementation.
Its payload is synthetic. It does not recover the private Rust type.

## Comparison and limits

Existing conc-w17 direct windows and w2-thinlto wrapper are already qualified.
Three 81-byte bodies and one 84-byte body agree in 263/263 bytes outside
the four object relocation fields per body. All 64 displacement bytes differ.
Each mask covers four bytes starting at offsets 38,59,66,77 for direct
or 41,62,69,80 for boxed. Each call or data edge is separately checked
against the target. The calls use memcpy via 0x64df508 and the catalogue's
core::option::expect_failed via 0x64df770. The LEAs resolve the exact
29-byte message and ready.rs line 32 column 35. Registry and vendor
path prefixes differ. Dynamic memcpy binding, allocator implementation,
drop glue, cleanup calls, full caller reconstruction and final link remain
outside this comparison. No target execution or whole-ELF equivalence.

The verifier checks actual PC-relative FDE fields at indexed records,
linear decode, poll branches and direct-edge reachability to constructor
returns assuming ordinary call fallthrough. It does not model exceptions
or resolve arbitrary indirect control flow. Two in-memory corruptions
change the consumed tag and a masked GOT displacement separately.
Both must fail for the expected reason. Next resolve the first three
caller types and the origin of 0x501 against the private hyper fork.

## Replay from repository root

Use the Boat cache and existing FDE index. The initial default offline
Cargo home lacked pin-utils. The preloaded /usr/local/cargo cache worked.
Cargo.lock pins only the probe, using futures-util 0.3.31 (MIT OR Apache-2.0)
without default features. The candidate archives are public crates.io
inputs with SHA-256 values checked in verify.py and logged in offline.txt.
Stage once if absent, then replay offline.

```bash
p=research/work-items/RE-002-node115-dep-vendored-crates-futures-util-proof
for i in 30 31 32; do
    curl -fsSL "https://static.crates.io/crates/futures-util/futures-util-0.3.$i.crate" -o "work/fu${i/31/}.crate"
done
CARGO_HOME=/usr/local/cargo bash "$p/replay.sh" >work/ready-check.txt
cmp "$p/offline.txt" work/ready-check.txt
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The script compares two clean release objects before logging the compiler,
object digest and ELF results. The full object hash can depend on the Cargo
source path. No captured code is run. Repository checks are make doctor,
make verify and make reproduce. Full integration tests belong to review.
