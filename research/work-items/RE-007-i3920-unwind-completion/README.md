# RE-007 #3920 DEX registry unwind completion

## Scope and result

This packet compares x86-64 Rust exception handling records with Linux
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are image virtual addresses. The node was parsed statically.
No node code or captured bytes ran.

The first-party `dex-registry` snapshot at
`40f329ca2ad8ed0e4ccdc754648acb81fec17af8` contains 579 windows,
689,580 code bytes. The snapshot filters `node115` code records by component
and excludes records with a dependency. [scope.tsv](scope.tsv) fixes those
IDs, ranges and target digests. Every range has a complete FDE and an
independently checked search entry. Later ownership edits can move a
window between components. Counts here use this pinned snapshot only.

| Proof source, one per start | Windows | Code bytes |
| --- | ---: | ---: |
| Prior equal records rebound to the target | 432 | 491,996 |
| Fresh object-to-image comparisons | 147 | 197,584 |
| Registered baseline accounted for | 579 | 689,580 |
| Additional comparisons outside that baseline | 8 | 40,324 |

The prior results in [prior.tsv](prior.tsv) are checked against the
current target. In precedence order they are 348 from RE-002 bulk, 30
build variants, 44 sweep W1, three RE-001 W37, five RE-007 CGU records
and two pair-B records. For the first three ledgers the original evidence
is the equal verdict plus a 16-hex-digit SHA-256 prefix over the compared
fields. The verifier recomputes that prefix and retains the full target
digest separately. The other three sources carry raw fields. These 432
historical comparisons did not require new Rust builds in this packet.

[summary.json](summary.json) gives the measured totals. Fresh measurements
include the following additional complete FDEs. The two main12 profiles
are bound independently despite equal pre-placement text hashes.

| Start | Probe | Code | FDE | Logical LSDA |
| --- | --- | ---: | ---: | ---: |
| `0x1c31270` | MainOrHip3 low, 16 units | 12,322 | 84 | 353 |
| `0x1e14ba0` | MainOrHip3 single | 8,281 | 84 | 453 |
| `0x23e6390` | Pair-A book constructor | 477 | 68 | 25 |
| `0x2d55d30` | Reassess central, distinct referents | 314 | 48 | 26 |
| `0x3c48b40` | Deployment checks | 1,746 | 84 | 23 |
| `0x40d4800` | MedianStreamTracker JSON | 4,602 | 84 | 225 |
| `0x45294a0` | Reserve gate, two units | 260 | 44 | 0 |
| `0x4ae7bd0` | MainOrHip3 high, 24 units | 12,322 | 84 | 353 |

## What changed in the comparisons

* A call in three cancellation loops belongs to an unwind-protected
  interval. At `0x2c472c0`, `0x55ac2e0` and `0x55ac680`, the direct
  call at +589 ends at +594 and resolves to `0x2bf9910`, `0x54dcfe0`
  and `0x54dd4f0`, respectively. The old probe's opaque sweep leaves
  the interval at +539. Using the existing mutable-state
  `ucancel::cancel_user_orders` with a Perp asset, reason 0x10 and
  flag true gives the target interval [528,594) and landing pad +866.
  The compiler's PLT32 field at +590 names that canceller. The verifier
  checks both that symbol and the three image destinations. The old
  LSDA differs at bytes 24, 28 and 30 even with identical text and RELA.
* A final FDE in an emitted object can have four more DW_CFA_nop bytes.
  All selected records match the entire stored length, including every
  trailing byte. Alternative codegen-unit counts, symbol mangling, or
  descriptive layout names change function order within a unit. For
  example, `check_hip3_wide` and `ExchangeWide` move the wide version
  away from the end of the unit. No instructions or padding were added
  to the bodies. [negative.jsonl](negative.jsonl) preserves 13 padded
  and three incorrect call-site records. The verifier rejects each
  after confirming equality of the text digest, relocations, CIE and
  personality with the selected build.
* For negative action filters the LSDA extends through the terminating
  zero of the exception specification. The earlier RE-007 CGU reader
  stopped at the type base. Twenty-six starts without an independent
  earlier full match were rebuilt here, including the three previously
  reported four-byte FDE differences. This preserves the older results.
* The first-party JSON reader at `0x3fac2d0` initially emitted 8,917
  bytes when saved compiler remarks used obsolete Rust crate
  disambiguators. Regenerating remarks from the original cold-callsite
  threshold of 56 resolves each of the three original inline directives
  uniquely. Applying them at the original call sites reproduces all
  8,972 bytes outside the measured relocation fields and the complete
  unwind record. The directives are probe settings. The original
  compiler flags and source names remain unknown.

## Evidence and normalization

For the 147 baseline comparisons the 197,584 bytes of code include
182,961 raw equal bytes. All 181,998 bytes outside 3,892 emitted
relocations and verified psABI rewrites agree. Types are 1,234 PC32,
1,844 PLT32, 808 GOTPCREL and six GOTTPOFF. Only those four-byte fields
and the six verified three-byte TLS instruction rewrites are excluded
from that code comparison. The four prior linked references listed in
`extract.LINKED` have their stored displacements restored to ET_REL
zeroes for object lookup. Their emitted relocation offsets, kinds and
addends must agree exactly. For `0x38cca40` the new comparison uses the
pair-A source in [sources.tsv](sources.tsv). The older failed same-size
constructor remains separate.

[objects.jsonl](objects.jsonl) stores the 118 distinct selected functions
from 85 relocatable objects across 73 build profiles. Each record includes
the profile, object name and digest, symbols, section/file offsets,
text relocations, raw CIE, FDE and complete emitted LSDA storage where
applicable. [measurements.jsonl](measurements.jsonl) gives results for
all 155 addresses, including raw code and frame difference offsets,
placed records, image coordinates, action filters and per-frame digests.
One emitted function can serve more than one start. The build profiles
do not form one linked component.

The verifier checks the sorted 135,313-entry `.eh_frame_hdr` against
the frame index. It resolves the CIE distance, function PC32 and
optional LSDA PC32. For `zPLR` it also follows the relocatable
DW.ref slot and verifies the image's RELATIVE relocation at
`0x64efa28` to `rust_eh_personality` at `0x5cad7b0`. The CIEs at
`0xca6ed8` and `0x103d604` occupy 56 distinct bytes. No frame
instruction is masked. The 147 baseline results cover 56 plain and
91 exception-bearing records, 11,060 FDE bytes containing 8,197 CFI
bytes, 1,176 header bytes, 1,157 call-site rows and 7,648 logical
LSDA bytes. The full emitted LSDA sections include 7,900 bytes with
alignment. All placed bytes agree.

## Reproduce

From the repository root, with this packet and the referenced sibling
packets installed, run the static check on Python 3.11 or later.

```sh
p=research/work-items/RE-007-i3920-unwind-completion
python3 -B "$p/verify.py" --registry --self-test
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The optional registry check binds the baseline ranges and target hashes
even after reclassification. The self-test rejects 2,193 corruptions and
checks the 16 saved alternate comparisons independently. The manifest
pins provenance and raw object metadata. The object verifier also reads
the actual symbols, section bindings and relocations from fresh ELF files.

For Linux x86-64 use rustc and Cargo 1.95.0, LLVM 22.1.2, GNU build
tools, Python 3.12, pyelftools and Capstone. Cargo runs offline and
locked against the harnesses' real dependencies. Registry dependencies
must be cached in advance using the packages and checksums in those
locks. The source snapshots used for the earlier builds were
`e1b9eb118c4697035519f3fb759cb368a164c6ea` for unchanged harnesses
and the baseline above. The median stream reader is from
`8463e8188ca65294aa0b0da26b5b5614f352154a`. The main, deployment and
reserve additions use the corresponding issue #3920 sibling packets.
[builds.json](builds.json) and [build.py](build.py) specify the source
trees, options, staging and dependencies. Build outputs and temporary
probe copies belong under a fresh scratch directory.

```sh
p=research/work-items/RE-007-i3920-unwind-completion
out=$(mktemp -d work/dex-unwind.XXXXXXXX)
python3 -B "$p/build.py" "$out"
python3 -B "$p/verify.py" --objects "$out" --self-test
```

For a focused replay, pass the same profile names after the output
directory to both scripts. For instance, `main12-low main12-high`
selects both twin profiles. A dependency profile is built automatically
when required. [offline.log](offline.log) records the disjoint verification
groups, including checks of newly rebuilt and retained objects. The
groups collectively exercise the measured profiles. File offsets,
symbol indices and whole-object hashes can change across workspaces.
The replay requires the same text digest, relocation list, full placed
CIE/FDE/CFI and raw LSDA bytes. The original file-level evidence is
preserved separately. There was no second clean build of every profile.

## Limits

This is a static unwind result for the listed functions. It does not
establish all helper or callee identities, prove every data or vtable
reference, recover global section order, establish identical exception
behavior at runtime, or yield a whole-node link. No registry, catalogue
or acceptance gate is changed. The next question is whether a shared
link of the reconstructed functions also reproduces their object
grouping, symbol destinations and section layout.
