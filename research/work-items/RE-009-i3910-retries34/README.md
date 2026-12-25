# RE-009 #3910 · Foundation retries and the AwsName cleanup gate

Linux x86-64 node #115, SHA-256
__a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301__.
This is static analysis. No captured program or generated probe is run.
The three functions came from the historical Storage scope and retain their
current Foundation ownership. The prior candidates match upstream
__179a52a43aab2940dcc59a4d27a533f2aab40afc__. The [input pins](INPUTS.sha256)
identify the source and comparison dependencies used here.

## Measurements

One offline Rust 1.95.0 ThinLTO build gives three complete functions.
Their 67 four-byte fields are resolved before comparing any held-out bytes.
All 2,076 code bytes then agree, a gain of 185 bytes over the three existing
candidates. The proposal retires 48 remaining masks covering 192 bytes.
Seven of those bytes were equal before the last placement.

| Function | Extent | Object equal | Outside object fields | Previous equal | Previous masks | Placed equal |
|---|---:|---:|---:|---:|---:|---:|
| 0x15612a0 sidecar copy | 654 | 580 | 578/578 | 608 | 12 | 654 |
| 0x1561530 recursive removal | 1,080 | 954 | 952/952 | 1,002 | 20 | 1,080 |
| 0x1563fc0 conditional cleanup | 342 | 278 | 278/278 | 281 | 16 | 342 |
| **Total** | **2,076** | **1,812** | **1,808/1,808** | **1,891** | **48** | **2,076** |

The [prior candidates](previous.json) preserve both generations of the
two retry records, including the original Storage provenance and the
[Wave 4](../RE-009-i3910-storage-relocations-wave4/) placements. Each new
retry object equals the original exercise bytes. Reapplying only the
previously occupied fields reconstructs the Wave 4 candidates. The earlier
[gate](../RE-015-node115-name-gated-cleanup-gate/) was already linked.
Clearing its 16 fields gives exactly this build's gate object.

[records.json](records.json) is the separate result of the unchanged
[reference verifier](../RE-009-i3910-storage-reference-check/verify.py).
It finds 36 code, 13 data, 10 symbol and four panic Location references
equal, including the 2,052-byte standard-library copy, 291-byte directory
predicate and the direct call from the gate into the 1,080-byte retry.
Both retries have every reference equal. Four gate references name
writable cells, one for configuration and three for the argument cache.
Their addresses are derived independently. Their runtime contents remain
unknown. There are no remaining position, callee or other mismatches.

## Reconstructing the bindings

[stage.py](stage.py) joins the existing
[generic retry](../RE-009-node115-checkpoint-retries/) to the gate,
uses the [file predicates](../RE-009-i3910-storage-reference-fixes/harness/base/src/fu.rs)
and the build-mode cell, and places the name getter in the configuration
crate. A second use retains the same removal specialization through a
function pointer. The gate itself calls that specialization directly.
The build keeps owned and borrowed anyhow messages, relevant filesystem
entry points and an address use of I/O error destruction in the predicate
module. This harness uses six code generation units for the store crate.
Names, module boundaries, the second caller, the Kind enum and the
configuration and argument initializers remain models.

[witness.py](witness.py) masks all three complete code spans including
alignment, all three search rows, all three FDEs and both exception-table
spans before resolving operands. The supplied function starts and the
neighboring search rows bracket each hidden region. Neighboring FDEs
give the shared CIE. Their exception tables bound each hidden table run.
The compiler supplies the individual lengths. Two different fills must
produce the same plan. Any direct read of a hidden range is rejected.

[predict.py](predict.py) uses the following disjoint evidence.

* The sole external direct copy call at 0x1505ee6 passes copy_file and
  delays of 1, 5 and 30 seconds. Thirteen direct users of the removal
  retry remain outside the hidden spans. In particular, the checkpoint
  creator at 0x1698c00 supplies remove_dir and calls the same directory
  predicate as 0x15020f0 and 0x1505de0. The caller at 0x5a07ec0 reaches
  the gate through its GOT slot after reading the mode byte at +0xb9a.
* Three retry peers at 0x1560ff0, 0x1561970 and 0x1561bb0 agree on the
  default delay slice, clock, duration conversion, formatter sequence,
  owned error construction, sleep assertion and cleanup. This selects
  among two schedule copies, 44 display functions, two list formatters,
  six owned error constructors, 332 aligned EINTR constants and six
  assertion slots. A file-open failure at 0x1501290 distinguishes the
  I/O error conversion from five alternatives.
* Three getters at 0x1564120, 0x15474d0 and 0x1568d80 read the byte at
  +0x48 and agree on the first force table and Location. A +0x18 getter
  at 0x1562300 selects another pair for the same global. The directory
  predicate, 0x1563bc0 and 0x1692ff0 agree on the second cell, its Once
  word at +24 and its distinct force table and Location. The crate split
  lets the compiler name the two Locations separately.
* The remaining fields use unique code or data matches, dynamic symbol
  and PLT records, or disjoint Rust and allocator witnesses. Each field
  is written as its predicted destination minus the address immediately
  after its four-byte displacement. The nonzero section offsets for the
  schedule end and Once word are included exactly once.

[comparison.json](comparison.json) retains unmodified compiler code,
the raw differences at each stage, candidate sets, exterior edges,
selected bindings, FDEs and exception rows. [placed.bin](placed.bin)
contains the complete functions in table order. No source field is
filled with a displacement read from a measured function.

## Unwind evidence and negative controls

| Start | Search row | FDE | FDE bytes | Exception table | Logical / aligned bytes | Sites |
|---|---|---|---:|---|---:|---:|
| 0x15612a0 | 0xba4064 | 0x10511d4 | 84 | 0x17a234 | 65 / 68 | 10 |
| 0x1561530 | 0xba406c | 0x1051228 | 84 | 0x17a278 | 89 / 92 | 14 |
| 0x1563fc0 | 0xba40c4 | 0x1051528 | 56 | 0x17a58c | 15 / 16 | 2 |

Every byte in this table and the shared 32-byte CIE at 0x103d604
agrees. Both the linked bytes and the separately decoded call-site tables
are compared. The [group control](group.log) shows why the distinction
matters. The direct profile of [group-check](../RE-009-i3910-group-check/)
has identical unrelocated removal code but ten exception rows. Its
six-byte calls at +0x164 and +0x32c have no landing pad. The joined
profile and #115 both cover the calls with pads +0x41b and +0x40d.

[gate-unwind.bin](gate-unwind.bin) contains only the gate search row,
FDE and 15 logical exception bytes, in that order. The proposal excludes
the one padding byte, the shared CIE, both previously registered retry
metadata sets and already-covered literals. The three gate ranges were
disjoint from all 187,880 data records at the upstream pin. Recheck
overlap when integrating against a newer registry.

[controls.json](controls.json) retains three independent compiled variants.
Using direct calls at both removal sites gives a 1,048-byte retry and
328-byte gate. Removing the I/O error destructor address from the file
module keeps all three object bodies but gives a 221-byte predicate.
Moving the configuration field access into the gate retains its 342 bytes
but aliases the two Locations. Each alternative fails a different check.
The replay also rejects 898 competing choices, all 67 omitted and shifted
fields, altered references, six text shifts and one low-bit change at
each of 2,532 code and metadata byte positions.

## Offline reproduction

Use the repository root on x86-64 Linux, rustc 1.95.0, Cargo with the
locked crates already cached, a C toolchain, GNU binutils, Python 3,
Capstone and NumPy. The script builds one profile at a time in fresh
private scratch. It authenticates the input pins and verifies the saved
records without changing a registry.

~~~sh
p=research/work-items/RE-009-i3910-retries34
(cd "$p" && sha256sum -c MANIFEST.sha256)
nice -n 17 bash "$p/replay.sh"
python3 -B "$p/proposal.py"
~~~

For the separate comparison on a tree containing the pinned group-check
archive, run `python3 -B "$p/group.py"`. The archive is read only after
the joined comparison and has no role in prediction. See [offline.log](offline.log)
for both Linux builds. Only temporary directory paths are abbreviated. All new work is MIT. The evidence is scoped to
these three Foundation functions and their listed dependencies. It does
not establish full Storage completion, runtime behavior or whole-node
equivalence.
