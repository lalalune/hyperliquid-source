# RE-009 #3910 · Archive reader cleanup at 0x26984f8

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF addresses are virtual. The node and the generated Rust executables
were read statically and never run.

The existing [archive scan comparison](../RE-009-i3910-scan-reference/)
accepts 39 of 41 direct operands at 0x2698000. One Rust Cargo link
now retains all 39 and matches the **696-byte cleanup** at 0x26b51d0.
[records.json](records.json) contains that single 1,484-byte caller,
with **40 of 41** references accepted by the unchanged checker.
The 514-byte in-place projection at 0x231bc30 still differs at 119
non-relocation bytes starting at +0x134. No bytes from the separately
matching projection were substituted.

## Which value is released

The range scan writes a height at rsp+0x110 and the first row word at
rsp+0x118. It copies the other 984 bytes to rsp+0x120. These are
the 1,000 bytes of `(u64, CheckedArchiveRow)` identified by the
[pair study](../RE-009-i3910-archive-pair-drop/). The growth call
at +0x3c8 lies in the exception interval +0x3c3 through +0x3ce
(exclusive end). On unwind the landing pad at +0x4ed passes the same
rsp+0x110 slot to the direct call at +0x4f8. The displacement field
starts at **+0x4f9**. This edge releases the still-owned pair.
The vector cleanup at +0x5b4 remains a separate 194-byte routine.

## One compiler decision

[build.sh](build.sh) calls the earlier archive staging routine unchanged.
That routine combines the real archive-block reader, archive-scan
harness, typed [row users](../RE-009-i3910-row-link/) and the prior
[scanner](../RE-009-i3910-archive-scan-match/). Its locked graph uses
bytes 1.11.1 and Serde 1.0.228. The build changes no Rust source between
cases. It keeps 32 codegen units and optimization level 3 on the
archive library, optimization level 2 on the final binary, ThinLTO and
overflow checks. [prelink.sh](prelink.sh) scopes the additional LLVM
option to the Rust compiler invocation for `node115_archive_block`.
The separate library invocation matters because it runs before final
ThinLTO.

| Case | Library option | Pair bytes | Scan matches |
| --- | --- | ---: | ---: |
| stock | Default thresholds | 620 | 39/41 |
| 250 | `-Cllvm-args=-inline-threshold=250 -Cremark=inline` | 620 | 39/41 |
| 251 | `-Cllvm-args=-inline-threshold=251 -Cremark=inline` | 696 | 40/41 |
| lean | `-Cllvm-args=-inline-threshold=251` | 696 | 40/41 |

The threshold was selected experimentally. It is not evidence of the
original build flags. The [250](inline-250.log) and [251](inline-251.log)
records preserve the four relevant success or refusal remarks in each
build. The estimated cost of inlining `<Vec<Log> as Drop>::drop` into
the vector's drop glue is 250. At threshold 250 LLVM declines the
inline. The resulting receipt destructor costs 115 and LLVM inlines
it into the ordinary receipt loop. The pair cleanup calls the larger
vector destructor.

At 251 LLVM first inlines the log-vector walker. The resulting receipt
destructor costs 355. LLVM keeps that call out of line on both the
ordinary path and the cold path with threshold 45. The compiler can
then inline the smaller receipt loop into the pair cleanup.

[decisions.json](decisions.json) preserves the costed remarks along this
path and the symbols actually reached in each of the two links. The
receipt walker costs 240 at threshold 250 and 130 at threshold 251.
The compiler considers several copies of the vector cleanup inside the
row destructor. Both runs include estimates of 115 and 150. The third
estimate falls from 345 to 235, so only the latter passes the ordinary
threshold. The cold threshold of 45 rejects all three in both runs.
The log aggregates several codegen units and does not determine which
copy survives ThinLTO.

[decisions.py](decisions.py) decodes direct calls in the linked pair to
distinguish the outcomes. In the 620-byte control, +0x38 leads to the
407-byte vector walker. In the 696-byte match, +0x4e and +0x25d lead
to the same 239-byte receipt destructor. The direct vector cleanup
persists on a different unwind path at +0x239 in the control and +0x23f
in the match. In the latter +0x85 also reaches the matching 173-byte
system transaction walker.
The two calls at +0x2b and +0x233 still reach a 429-byte block body
destructor where the node uses 446 bytes at 0x26ac2d0. The pair's
**22 of 24** direct matches are separate from the scan totals.

## Direct checks and remaining differences

[links.json](links.json) keeps the four complete scan records, the two
matching pair records and their link evidence. Each ELF has 145 retained
Rust object inputs in its own link map. [capture.py](capture.py) uses
the original classifier, discards its temporary displacement overlay and
finds the exact `BlockReader::scan` symbol. The alternative
`scan_keep` is never selected. Each live helper is resolved through
that ELF's own calls, GOT and PLT and checked against its compiler
definition. Both successful links reach the pair starting at 0x3d23b0
from the scan at 0x3ba300. The recorded 251 and lean ELFs are identical,
SHA-256 `04f6a340bbf0d40050f2c8f7531b64aeb763c1d8098aa462f9a13a29f90e961e`.
Stock and 250 have different full ELFs but the same scan reference
records. The only changed field between either control and either
successful build is +0x4f9 after applying the original source-path
normalization.

| Function | Object equal | Linked equal | Fields | Equal outside fields | Exception sites |
| --- | ---: | ---: | --- | ---: | ---: |
| Scan | 1,330/1,484 | 1,333/1,484 | 30 GOTPCREL, 10 PLT32, 1 PC32 | 1,320/1,320 | 15 |
| Pair | 602/696 | 617/696 | 10 GOTPCREL, 14 PLT32 | 600/600 | 14 |

Each relocation covers four bytes. The raw object and linked equality
counts include any coincidentally equal displacement bytes. The
[scan placement](../RE-009-i3910-archive-scan-match/placed.hex) and
[pair placement](../RE-009-i3910-row-link/placed.bin) supply earlier
predictions. The replay checks their hashes and all 2,180 predicted
bytes separately, then follows every field in the actual compiler link.
The classifier reads target operands to test the result. No new
placement, registration, ownership or coverage is claimed.

For both functions [check.py](check.py) also verifies the object and
linked CIE, CFI, personality and LSDA against #115. Relocatable CIE
personality pointers and FDE LSDA pointers are checked by identity and
table contents using the shared unwind reader. The linked comparisons
use exact programs including padding. The reader permits only its
documented four terminal DW_CFA_nop bytes on an input object's final
FDE. The recorded comparisons need no such exception. The 144 rejected
controls include every linked and predicted displacement, altered CIE,
CFI, LSDA and landing pad, a changed RELA addend, a missing field, a
foreign image and a falsely accepted projection.

This narrows one existing Storage reference. The remaining projection,
two nested block drops, other transitive calls, runtime unwind behavior
and whole-node equivalence are open.

## Reproduce

From the repository root with authenticated #115, Python 3.12, NumPy and
Capstone, run the static replay.

```sh
p=research/work-items/RE-009-i3910-scan-pair
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum -c "$p/inputs.sha256"
python3 -B "$p/check.py"
python3 -B "$p/decisions.py"
```

The Linux build needs Rust and Cargo 1.95.0, LLVM and LLD 22.1.2,
GNU binutils, patch, g++, libclang and the same offline dependencies
as the archive portion of [scan-reference](../RE-009-i3910-scan-reference/).
Choose a fresh work directory. `NATIVE_DIR` optionally identifies the
checkpoint build's directory containing librocksdb.a and libsnappy.a.
With no override, the script builds those archives offline.

```sh
mkdir -p work
nice -n 17 bash "$p/build.sh" work/scan-pair
python3 -B "$p/check.py" work/scan-pair/evidence
python3 -B "$p/decisions.py" work/scan-pair
```

[build.log](build.log) records a clean Cargo run against the merged
[inputs](inputs.sha256) on one CPU of an existing Linux worker. It
used a fresh target directory and the two native archives hashed in
that log. The command was
`NATIVE_DIR=../native taskset -c 9 nice -n 17 bash "$p/build.sh" work/merged`.
The script touches the private reader before each invocation because
Cargo does not fingerprint the wrapper's environment variables. A
marker requires an actual archive-library compiler invocation in each
case. Cargo diagnostics and maps remain under the work directory.
[rerun.log](rerun.log) verifies a second extraction from all four
links with identical output files. [offline.log](offline.log) records
the local replay. The observed file hashes and link addresses can
change with paths or dependencies.

## Checks across source changes

Each row below is a separate four-case build with a fresh Cargo
directory. The command above used the indicated directory as its final
argument. The checkpoint reader is
`src/node115-db/rocksdb-checkpoint/kv.rs`. Its digest is abbreviated
here and recorded in full with the other 85 input digests.

| Directory | Checkpoint reader | Input hashes | Build | Raw link records |
| --- | --- | --- | --- | --- |
| work/diagnostic | e8cc2f18 | [historical](historical.sha256) | [log](historical-build.log) and [repeat](historical-rerun.log) | [gzip](historical-links.json.gz) |
| work/current | 208ff9ec | [interim](interim.sha256) | [log](interim-build.log) | [gzip](interim-links.json.gz) |
| work/merged | 72ff6f0b | [merged](inputs.sha256) | [log](build.log) | [JSON](links.json) |

The first run used the original 34 input pins. The remaining 52
database inputs were hashed from the same checkout before the second
run. The database manifest, checkpoint reader, database home,
directory handling, publish and restore sources changed in the interim
build. Only the checkpoint reader changed after that. The static replay
checks each earlier link separately and requires the selected caller
record to equal the merged record in full. The earlier source snapshots
are identified by their pins. Rebuilding the earlier experiments
requires those snapshots.
