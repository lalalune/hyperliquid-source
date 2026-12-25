# RE-009 #3910 · Archive values and snapshot length errors

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This packet checks five existing Foundation / vendored-crates registrations.
The [Storage reference ledger](../RE-009-i3910-storage-integration/edges.tsv)
has eleven direct calls into these functions. All addresses are ELF virtual
addresses. The node was used only as static input.

## Result

Five whole compiler sections match five whole #115 FDEs. All 128
relocations were computed before comparing the linked code, including the
62 previously masked fields. The full 6,684 bytes match without masks.
This adds 219 equal bytes over the registered candidates. Ownership, IDs,
labels and intervals stay unchanged. No new caller, data, unwind, runtime
or component completion credit follows.

| Start | Typed role from caller | Bytes before / total | Compiler fields | Previously masked fields | Output offset |
| --- | --- | ---: | ---: | ---: | ---: |
| `0x17b82e0` | EvmBlockWire enum | 679 / 725 | 13 | 13 | 0 |
| `0x196d300` | Vec of SystemTxWire | 1,845 / 1,902 | 36 | 16 | 725 |
| `0x18c9bc0` | Address to nested precompile map | 2,020 / 2,073 | 39 | 15 | 2,627 |
| `0x1a3cfa0` | Vec of ReceiptWire | 1,845 / 1,902 | 36 | 16 | 4,700 |
| `0x2cf1300` | serde_json::Error invalid_length | 76 / 82 | 4 | 2 | 6,602 |

## What the readers accept

[contracts.log](contracts.log) records the actual post-comparison
instruction checks and literals. [archive_tags.rs](archive_tags.rs) exercises
the current [Rust archive reader](../../../src/node115-db/archive-block/lib.rs)
with synthetic complete rows. The following interpretation combines that
code, the [wire types](../../../src/node115-db/archive-block/wire.rs),
[rmp-serde 1.3.0](../../../src/node-runtime/vendor/rmp-serde-1.3.0/src/decode.rs)
and the static observations.

* The map form of EvmArchiveBlock requires block and receipts. Omitted
  system_txs and read_precompile_calls default to empty, and an omitted
  highest_precompile_address becomes None. The five-position sequence
  requires the last slot even for nil. Extra declared positions produce a
  length error. Trailing bytes after one value are a separate case. The
  outer decoder does not require end of input.
* For the block, a single-entry map carries identifier and payload.
  `0x17b82e0` calls the identifier at `0x18c10c0`, then the SealedBlockWire
  reader at `0x18eabc0` on success. Other map lengths fail. A bare valid
  identifier takes the unit path and reports a missing newtype payload.
  Text and binary names compare exactly seven bytes against Reth115.
  The binary comparator is `0x22dc350`, the text comparator `0x22dc420`.
* Numeric index **zero** also selects Reth115 when carried as a positive
  fixint or MessagePack uint8/16/32/64. The identifier reaches the numeric
  dispatcher at `0x340a0e0` through slot `0x64e28c0`. All five zero
  branches reach the success tag 9 at `0x340a350`. Unsigned one takes
  the invalid-value path with `variant index 0 <= i < 1`. The four signed
  encodings of zero take invalid-type paths. Their Expected table
  `0x6489080` has method `0x44dc1b0` and literal `variant identifier`.
  These are Serde enum index semantics. The writer still emits the name.
* The archive reader at `0x1968f20` passes zero as allow_bytes to both
  vectors. It forwards the readable flag for the outer map, as does
  `0x2799980` for the inner map. In the binary reader, bin8/16/32 supply
  a sequence of unsigned bytes. Empty bins yield empty collections.
  A single byte cannot provide a ReceiptWire, SystemTxWire or a pair.
  All 2,304 combinations of field, bin width and one-byte value failed
  in the Rust test. Both map levels accept maps and sequences of pairs.
  Their ordinary visitors reference the duplicate-key diagnostic and
  call distinct sorted builders. Array and byte sequence readers for the
  outer map share the same builder. The tuple diagnostic alone admitted
  two callbacks. Only the ordinary one reads an address and inner map.
* `0x2cf1300` formats the invalid-length error on the file snapshot JSON
  request path. Its three calls come from `0x1fba100`. The archive rows
  use MessagePack. The snapshot request uses a separate Serde content
  visitor. This packet leaves the request schema and file operations
  unchanged. The positional coin default and its tests are a separate
  review item.

## How destinations were predicted

[inputs.py](inputs.py) reads the saved [Rust compiler
extract](../RE-009-i3910-archive-decoders/objects.json) and only the
enum's compiler frame from [decode-full](../RE-009-i3910-decode-full/children.json).
All unlinked bytes also agree with the original compiler candidates in
the [prior chains](previous.json). The reader roles were known from
earlier work, including the [parent placements](../RE-009-i3910-archive-decoders/).
This is a retrospective test. The replay uses disjoint raw observations
of those parents and their unlinked sections. It never feeds their earlier
link predictions or the registered partial placements into the predictor.

[verify.py](verify.py) authenticates the artifact, overwrites all five
complete code ranges simultaneously and removes their FDE entries from
the search index. [predict.py](predict.py) sees the redacted image.
Zero and trap fills reproduce the frozen [prediction](prediction.json)
SHA-256 `cd1b2f91f1b90223088fccbd6f23d3a8daf3e9dc71331c812c972eda0313cf12`.
Each rel32 field uses S + A − P. Only then does the verifier release
the original image for [comparison](comparison.json). The three disjoint
parents match their compiler sections outside their relocations.
Eleven compiler-named calls and twelve typed callback or drop references
agree with the actual operands.

1. The two vector sections share one template. There are 28 disjoint
   matches and 461 for the map. A shared short-read descriptor narrows
   them to 10 and 155. These agree on 20 and 22 fields respectively.
   Each pair of switch references is located by matching all 225 + 18
   signed cells to peer-relative instruction boundaries. The second
   base is 900 bytes after the first.
2. The numeric callback uses the single intervening GOT slot where the
   two immediate outside reader neighbors have a 16-byte gap. This is
   a layout assumption. It predicts all 7 eligible vector peers and 99
   eligible map peers, skipping 3 and 56 for missing or differently spaced
   evidence. The selected RELATIVE slots lead to matching 699- or
   715-byte callback shapes. The vectors use the same comparison set.
3. The disjoint binary visitor at `0x183e710` binds three different Expected
   tables through typed visit_u8 calls. The two vector tables say the
   same thing but identify different specializations. Each collection
   drop has three external references. A Result drop must call its
   children plus the error drop. These local searches use
   `0x1800000..0x18c0000` for wrappers and `0x2600000..0x2890000`
   for collection visitor callers. The SystemTxWire and ReceiptWire
   elements, their error descriptions, collection drops and the nested
   map's ReadPrecompileResult reference distinguish the reader arms.
4. The enum uses a single disjoint compiler peer, nearby error sites,
   and the Reth115 and SealedBlockWire descriptors. **Offset 496 depends
   on a use-count assumption.** Of 24 compiler-shape-compatible 118-byte
   helpers, eight match the local diagnostic. Only `0x18bf580` has no
   detected exterior E8/E9, REX.W RIP-relative LEA or RELATIVE pointer.
   This assumes a distinct live specialization. The scan covers the
   listed forms from disjoint FDEs, with no claim about all indirect
   uses or dead code. All 23 alternatives fail the final byte test.
5. Five peers agree on the length formatter's count method and format
   string. Adjacent unknown-field and unknown-variant formatters agree
   with three parent calls on the JSON custom method. External LEAs in
   the surrounding 4 KiB on either side select one Display thunk.

The earlier [rmp-inner-fields](../RE-002-node115-rmp-inner-fields/)
left 15 fields here in the map, including its numeric slot, visitors and
destructors. [Wave 3](../RE-002-i3929-vendor-wave3-peer-relocations/)
left 16 per vector. The new replay starts from their unlinked inputs.
The enum has matching normalized compiler and disjoint peer frames.
The other four have matching peer frames only. The checks cover range,
CIE, CFA, personality, parsed LSDA and types where present. No linked
unwind or whole-ELF equivalence is asserted.

## Reproduction and controls

From the repository root with Python 3.12 and Capstone 5.0.7, use the
following commands. The verifier reads the existing compiler records.
The [original Linux build instructions](../RE-009-i3910-archive-decoders/)
describe their extraction.

```sh
p=research/work-items/RE-009-i3910-rmp37
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"
python3 -B "$p/contracts.py" | cmp - "$p/contracts.log"
```

[offline.log](offline.log) includes optional `--propose` output to a
private path. Both Python modes gave identical results. Four perturbed
evidence sets fail before release. The final raw check rejects all 41
alternative links, 128 single-field shifts and 6,684 individual byte
mutations. Each of the 62 old masks would conceal its own test mutation.

On an existing x86-64 Linux Boat worker, one CPU at nice 17, Rust 1.95.0
compiled lib.rs, checked.rs, transaction.rs and wire.rs together with the
prebuilt archive dependency libraries from the offline build. Native
RocksDB and HTTP features were disabled. [rust.log](rust.log) records
all 13 passing tests and input digests. The [first run](rust-first.log)
passed 12. Its [test patch](first-test.patch) reconstructs the original
wrong expectation of EvmBlockWire in the signed-zero message. Checking
the actual Expected method corrected only the test. The captured image
was never executed.

To repeat the Rust run, pass an empty output directory, the prepared
archive dependency directory and the eight library basenames listed
in rust.log with lib and .rlib removed. The final arguments below use
the recorded dependency build. Other builds may have different suffixes.

```sh
bash "$p/rust.sh" src/node115-db/archive-block "$scratch" "$deps" \
  alloy_consensus-85ae400bfc83fca7 alloy_eips-829783b79175037c \
  alloy_primitives-d36ed0804182ad90 alloy_serde-8763ebcd1b9589e5 \
  node115_base-c9bb50ca14e7cdfd once_cell-dd9e5d74a34307ec \
  rmp_serde-48554859e22747ce serde-a64571a23b5554ac
```
