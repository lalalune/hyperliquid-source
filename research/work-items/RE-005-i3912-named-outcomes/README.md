# RE-005 #3912 · MessagePack namedOutcomes collection

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Which representation of the pairs in namedOutcomes reproduces the owned
buffer writer? One new 1,180-byte rmp-serde instance at 0x52f9a30, allocated
to foundation under vendored-crates. The action-wire caller is an xref
outside this lane. It and the supporting helpers receive no credit here.
No acceptance gate changes.

## Reproduce

Repository root at 6fbce5931b plus this packet, Linux x86-64, rustc 1.95.0
(59807616e, LLVM 22.1.2), Cargo 1.95.0, Python 3.12.3, pyelftools 0.33,
Capstone 5 and GNU binutils 2.42. Use fresh work directories. All builds
are offline. Neither the harness nor any captured executable runs.

```sh
p=research/work-items/RE-005-i3912-named-outcomes
sha256sum artifacts/node/115/hl-node
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-005-i3912-liquidate-rmp/liquidate.py work/fresh28-control --build --control
for mode in pairs normal tuple scalar small repeat; do
    bash "$p/build.sh" work/fresh28-control "work/nat28-$mode" "${mode/repeat/pairs}"
done
python3 -B "$p/census.py" work/nat28-{pairs,repeat,normal,tuple,scalar,small} >work/check28p.log
diff -u "$p/offline.log" work/check28p.log
```

The liquidate control builds the RE-010-i3912-action-serializers-rmp0814
locked dependencies including serde 1.0.229. This packet compiles the
independent main.rs with rustc directly. Disposable copies of rmp 0.8.14
and rmp-serde 1.3.0 have three inlining hints. Allow inlining write_marker,
always inline UnknownLengthCompound::from and leave SerializeSeq::end
out of line. No behavior changes to the dependencies. Build flags include
opt-level 3, overflow checks, ThinLTO, three units and saved objects.
Named supplies a dynamic newtype name, and additional vectors exercise
shared reserve specializations. They model compiler context only.

To regenerate, add `--write` to the Python census command. To register,
use `--register` separately, then `make catalogue`,
`python3 tools/byte_window_overlaps.py` and `make verify catalogue-check`.

## Observations

All addresses are ELF VAs. At 0x50caf0d the caller loads namedOutcomes
at 0x91c1c7, length 13. After writing the key it advances the input
pointer by 96, loads UnvalidatedCollection at 0x935e60, length 21,
and calls 0x52f9a30 at 0x50caf42. The comparison follows the compiler's
own relocation symbol from that exact call.

The callee first checks for the ten-byte _ExtStruct sentinel. Its error
path uses expected tuple at 0x9205d5. For the observed name it reads
the vector pointer and length at offsets 8 and 16. A nonzero upper
length word selects a temporary buffer with initial capacity 128.
The first element can be peeled when the serializer checks for byte
sequences. Each 48-byte element emits 0x92 and two strings, with
pointer and length at +8/+16 and +32/+40. The buffered loop checks
the u32 counter against 0xffffffff before incrementing. Its overflow
location at 0x64a46c8 agrees at encode.rs line 525 column 17, with
different source path prefixes and lengths. At 0x52f9e4c the writer
calls sequence end, 0x5306d60. The latter has a tail release through
0x64df4a0 and a separate unwind cleanup.

## Implementation and comparison

The model uses an Index newtype for quote_token and a two-string tuple
struct for the question, fallback and outcome pairs. The layout and
wire keys follow the RegisterTokensAndQuestion model in
src/node115-alt-trading-action-serialize/src/outcome.rs. The tuple
struct is an inference about serialization. These bytes do not uniquely
identify the original Rust types.

| FDE start | Role | Raw equal | Equal outside relocation fields |
|---|---|---:|---:|
| 0x52f9a30 | newtype writer | 1107/1180 | 1092/1092 |
| 0x50cad30 | supporting caller | 777/842 | 762/762 |
| 0x5306d60 | sequence end | 272/298 | 270/270 |
| 0x57cee80 | array length | 280/291 | 275/275 |
| 0x57cf5d0 | string | 623/650 | 614/614 |
| 0x57cfd20 | unsigned integer | 874/901 | 865/865 |
| 0x57d0b20 | marker | 78/78 | 78/78 |
| 0x5963a10 | reserve | 132/142 | 130/130 |
| 0x5963650 | finish growth | 221/233 | 217/217 |

All nine complete FDEs and matching STT_FUNC sections reproduce together,
one raw and eight relocation-qualified only. The combined cross-check
covers 4,364/4,615 raw and 4,303/4,303 fixed bytes. The 78 fields are
four-byte PC32, PLT32 and GOTPCREL displacements with addend -4 except
the caller's suffix load at +229 with addend +6. bodies.bin contains
only the unlinked 1,180-byte writer. census.json lists every operand,
the 22 fields on the writer, and separate supporting records. The
checker verifies direct symbol sharing, string bytes, GOT relocations,
memcpy, the growth paths and the panic location. It also checks the
bodies for checked-add panic and allocation error outside their own
relocations. CFI row changes agree. The two LSDAs are byte-equal.
No vtable operand was found.

## Controls and gaps

* Unhinted UnknownLengthCompound::from retains 1,180 bytes with 39 fixed
  differences at +390 through +468. The candidate hoists configuration
  loads above allocation. The target loads them after allocation.
* A plain Rust tuple produces 935 bytes and a 421-byte caller. A bare
  u64 token leaves the 1,180-byte body unchanged but gives 854 bytes
  for the caller. Removing the aligned vector preserves both comparisons
  but reduces finish_grow to 206 bytes versus 233.
* The verifier rejects one-byte extent changes at both bounds of the
  length test and XOR-1 at every byte including the observed operands.
  The operand checks use measured destinations. They do not predict
  final placement.

Allocator internals, transitive error paths, external unwind behavior,
the original compilation graph and full component identity remain open.
Next distinguish the pair representations in the other MessagePack
writer modes reached from OutcomeDeployOperation.
