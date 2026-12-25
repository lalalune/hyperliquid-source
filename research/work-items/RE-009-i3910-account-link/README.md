# RE-009 #3910 · Persisted account and contract read dependencies

Can disjoint code and data identify the remaining linker fields for the
account reader, its pinned getter and the contract error conversion?
This static replay uses only Linux x86-64 node #115
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The source baseline is `1a44c5446b56342ae2f52e78b93bf332fdf78dd0`
with the Storage work in progress. [Comparison records](comparison.json)
pin all direct probe inputs and the locked dependency graph by SHA-256.

## Results

The 95 compiler fields reproduce the three complete functions without
masking any bytes in the final comparisons. All intervals are ELF virtual
addresses with exclusive ends. All three existing Storage records retain
their vendored-crates ownership and original candidate evidence.

| Function | Interval | Object equal | Prior equal | Placed equal | PC32 / PLT32 / GOTPCREL |
|---|---|---:|---:|---:|---:|
| [DbAccountInfo MessagePack decoder](../RE-009-i3910-account-visitor/README.md) | 0x3262b90..0x32642c1 | 5655 | 5655 | 5937/5937 | 29 / 26 / 18 |
| [RocksDB owned-key read](../RE-009-i3910-pinned-account-read/README.md) | 0x3d5e960..0x3d5eb99 | 505 | 565 | 569/569 | 1 / 2 / 13 |
| [REVM error to rmp-serde](../RE-009-i3910-contract-decoder/README.md) | 0x3046600..0x30466bd | 165 | 165 | 189/189 | 2 / 2 / 2 |

The prior getter already had 15 fields placed. The three prior candidates
left 80 fields masked across 6,695 bytes. They matched 6,385 raw bytes.
The fresh objects match 6,325 raw bytes before any placement, including
all 6,315 bytes outside the fields. [placed.bin](placed.bin) contains only
the compiler outputs after S + A − P in table order, starting at file
offsets 0, 5937 and 6506. The measured improvement over the prior
candidates is 310 equal bytes. The denominator is unchanged.

## How the predictions are made

[extract.py](extract.py) reads only compiler objects. It verifies each
STT_FUNC, full section extent and object digest, then exports the raw
functions, RELA entries, directly used helper templates and constants,
unwind records and switch addends to [compiler.json](compiler.json).
[verify.py](verify.py) authenticates the full image and reads the unwind
header. It erases all three bodies and all three FDEs simultaneously
before constructing the search index. The known starts, FDE locations,
remaining image and earlier analysis guide this retrospective experiment.
It never uses a held-out operand to pick a binding. The prediction hash
is emitted before comparison with the original bytes. Both 0xcc and 0x90
fills produce the same prediction and comparison hashes.

* Disjoint callers establish the paths. The account checkpoint call at
  0x3d4af52 enters 0x3d48330, which calls the decoder at 0x3d4837b.
  Four E8s enter the getter. The point call at 0x3d488d8 and checkpoint
  call at 0x3d4b675 reach 0x3d484f0, then 0x3916520, which calls the
  error conversion at 0x39167e3. Both wrappers store depth 32.
* [Anchors](anchors.json) identifies 14 fully placed library slices and
  a compiler template for the compact writer. Each has a unique disjoint
  FDE match. The writer search ignores its listed four-byte relocations.
  Named dynamic imports, RELATIVE slots and the unwind PLT identify the
  external references. Other helper searches ignore only their compiler
  fields, then check shared symbols or the Expected vtable assignments.
* One formatter/table pair spells `struct DbAccountInfo`. Its three
  cold visitors identify the rmp-serde conversion at 0x3046740. That
  conversion and the common EOF record resolve repeated MessagePack
  helpers, including the disjoint sources of the panic records. Four
  file descriptors share the compiler's line, column and source suffix.
  The source prefix and filename length differ on the target. All 481
  switch addends predict one contiguous 1,924-byte table at 0x6ffd00
  with five bases and decoded instruction destinations.
* Among 44 formatter templates the duplicate-field literal and its
  conversion identify one formatter in 83 disjoint sequences. Follow
  the LEAs into the stack pointer and length-one stores. Two other
  decoders agree on `b` at 0x7932e5, four on `n` at 0x7932e7 and
  three on `c` at 0x793bef. The initial hypothesis that the compact
  writer shared those literals failed at +0x15ca, +0x15d3 and +0x15dc.
  Substituting each writer copy remains a negative control.
* The three numeric dispatchers share a prefix with their respective
  Rust templates and load the same EOF descriptor. Their error calls
  select Expected labels with 12, 8 and 4 distinct visitor methods for
  the struct, field identifier and nonce respectively. The field case
  has 269 potential GOT slots. One survives the external-use test and
  its eight visitors select 0x646c8b0 among 1,560 possible field tables.
  This also resolves the three field error visitors independently of
  the hidden code.

### Conditional choice among copies

The disjoint-use test scans all alignments in the remaining .text for
a signed 32-bit PC-relative reference ending at the next instruction.
Every rejected candidate has a decoded instruction witness in another
FDE. The test also checks RELATIVE addends. There is one survivor for
each group in the comparison record. The getter's other 152-byte
diagnostic belongs to the 576-byte read at 0x2a0d810, which also calls
one of five matching cleanup bodies. Four cleanup copies have disjoint
users. The survivors are 0x7bd742 and 0x3d59410. The EIP-7702 strings
give lengths 28, 36 and 28. The competing length and pointer arrays
are referenced eleven bytes apart in the same visible function. The
surviving arrays are 0x797980 and 0x6464fd8.

This inference assumes the linker retained those copies for live users
of the observed forms. A retained dead copy, an unrecognized reference
form or unexpected cross-unit sharing could defeat the inference. The
same-symbol and duplicate-literal predictions also assume shared layout
within the corresponding compiler families. The final byte comparisons
test those predictions against this exact ELF. They provide no general
linker model.

## Unwind and controls

All three use the 32-byte CIE at 0x103d604 via personality slot 0x64efa28.
Each full compiler LSDA has one occurrence in .gcc_except_table. The
replay uses that location, the header FDE pointer, CIE and function start
to place and compare the entire FDE, including CFI.

| Function | FDE address and size | LSDA address and size |
|---|---|---|
| Decoder | 0x11d9664, 84 B | 0x2a73f0, 80 B |
| Getter | 0x125d744, 84 B | 0x306048, 16 B |
| Conversion | 0x11cfcec, 64 B | 0x29b230, 16 B |

The checks reject both one-byte start shifts, truncation, every
individual addend increment, all 55 per-function symbol shifts and 278
wrong-copy substitutions. They flip the low bit once at each byte of
the code, CIEs, FDEs, LSDAs and complete switch and reject every change.

## Reproduce

Run from repository root on Linux x86-64 with Python 3.12, Capstone 5.0.7
and pyelftools 0.33. The fresh build requires rustc 1.95.0, libclang 18
and a populated offline Cargo cache for the
[locked binding probe](../RE-009-node115-db-table-delete/Cargo.toml).

```sh
q=research/work-items/RE-009-i3910-account-link
(cd "$q" && sha256sum -c MANIFEST.sha256)
python3 -B "$q/verify.py"
python3 -B -O "$q/verify.py" --fill 90
nice -n 19 bash "$q/rebuild.sh"
```

[rebuild.sh](rebuild.sh) uses a new directory under work/, release
ThinLTO, overflow checks and one Cargo job. The account rlib and reader
use 16 codegen units, the two-caller getter uses two, and [error.rs](error.rs)
retains the concrete rmp-serde conversion with eight. The RocksDB binding
probe allows unresolved symbols. No built probe, node or visor is run.
Fresh object exports must equal the saved export except for the Cargo
prefix-dependent filename lengths of four validated rmp-serde source
locations. The two observed builds produced identical exports.
`verify.py --write` regenerates the comparison and placed bytes from
the saved export. [offline.log](offline.log) includes selected build
lines and both complete final comparisons. [NOTICES](NOTICES) retains
the upstream terms.

## Limits

This packet resolves operands only. It awards no helper, metadata or
new function credit. The disjoint error conversion at 0x3046740 calls
jemalloc where the account probe references malloc. The error drop is
235 vs 56 bytes. Numeric helpers are 718 vs 715, 705 vs 705 and 780 vs
798 bytes. The equal-size helper still has seven non-field differences
starting at +617. The exact dependency fork, complete link, runtime
behavior and full Storage denominator remain open. No gate changes.
